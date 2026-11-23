//! CT-DEP-26 (unit half; SEAM-19 §3.8, INV-DEP-27): the full `ResourcePreset` and its fit check.
//!
//! - DENY, one per rule 1-7 (and per clause where a rule has several): each refusal is `DEP_PRESET_UNFIT` naming its
//!   rule; several broken rules are all reported.
//! - ALLOW: the shipped `empty-core` presets and the generic-host stub are unbudgeted (not evaluated, never a fit);
//!   `fit-bf3-8c@1` fits fsp01's 8 online CPUs with the expected sums; lb and storage may share CPUs; the §3.8
//!   starting table fits its 16-CPU card and is refused on 8 online CPUs, naming the offline ones; the generic-host
//!   `dev-generic-c7i-16xlarge@3` fits the c7i.16xlarge (facts from storage's own log on that host) and is refused on
//!   8 CPUs / 16 GiB; every budgeted shipped and generic c7i preset caps storage's open files at or above its need
//!   (generic `@4` supersedes `@3`, S5.6-3a-R1).
//! - Independent oracle: the fixtures' card totals equal the values the committed r3 BOM records, read here as plain
//!   JSON (never through `nv-stx-config`).
//! - Schema/parser agreement: `schemas/config/resource-preset.v1.schema.json` and `ResourcePreset::from_json` accept
//!   the same allow fixtures and refuse the same shapes; the rules a schema cannot state (memory_high ≤ memory_max, a
//!   duplicate key) are named in the schema's description and refused by the parser. The validator below evaluates
//!   `type`, `const`, `enum`, `required`, `properties`, `additionalProperties: false`, `dependentRequired`, `$ref`,
//!   `minimum`, `maximum`, `minLength`, `maxLength`, `items`, `minItems` and `maxItems`; `pattern`'s oracle is the
//!   parser.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)] // test crate; SEAM-01 §3.11

use nv_stx_config::preset::{
    FitOutcome, FitRule, FitSummary, MAX_BASELINE_SERVICES, MAX_SAFE_INTEGER, MAX_SLICES,
    MAX_UNITS_PER_SLICE, Observed, PlacementProfile, PresetFileError, PresetUnfit,
    REGISTERED_HARD_CAP_BYTES, ResourcePreset, check_fit,
};
use serde_json::{Value, json};

const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;
const FIT: &str = "fit-bf3-8c@1";
const TABLE: &str = "starting-table-16c@1";

fn repo(rel: &str) -> String {
    let p = format!("{}/../../{rel}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("harness: {p} unreadable (NO DATA): {e}"))
}

fn fixture(id: &str) -> Value {
    serde_json::from_str(&repo(&format!(
        "schemas/config/fixtures/resource-preset/{id}.json"
    )))
    .expect("harness: fixture is not JSON (NO DATA)")
}

fn parse(v: &Value) -> Result<ResourcePreset, PresetFileError> {
    ResourcePreset::from_json(&v.to_string())
}

fn hosted(h: &[&str]) -> Vec<String> {
    h.iter().map(|s| (*s).to_owned()).collect()
}

/// The r3 BOM, read as plain JSON (the independent oracle; never `nv_stx_config::bom`).
fn r3() -> Value {
    serde_json::from_str(&repo("evidence/bom/bf3-b3220-fsp01-dev-r3/bom.json.raw")).unwrap()
}

/// fsp01 as the agent sees it under `nr_cpus=8`: the r3 BOM's usable RAM and CPUs 0-7 online.
fn fsp01() -> Observed {
    Observed {
        ram_bytes: r3()["card"]["usable_ram_mib"].as_u64().unwrap() * MIB,
        online_cpus: (0..8).collect(),
    }
}

fn fit(v: &Value, observed: Option<&Observed>, h: &[&str]) -> Result<FitOutcome, PresetUnfit> {
    check_fit(&parse(v).unwrap(), observed, &hosted(h))
}

fn unfit(v: &Value, observed: Option<&Observed>, h: &[&str]) -> PresetUnfit {
    let e = fit(v, observed, h).expect_err("the preset was admitted");
    assert_eq!(e.code(), nv_stx_errors::dep::DEP_PRESET_UNFIT);
    assert!(!e.failures.is_empty());
    e
}

/// The rules the refusal names, each once.
fn rules(e: &PresetUnfit) -> Vec<FitRule> {
    let mut r: Vec<FitRule> = e.failures.iter().map(|f| f.rule).collect();
    r.dedup();
    r
}

fn unit<'a>(v: &'a mut Value, name: &str) -> &'a mut Value {
    v["slices"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .flat_map(|s| s["units"].as_array_mut().unwrap().iter_mut())
        .find(|u| u["unit"] == name)
        .unwrap_or_else(|| panic!("harness: no unit {name}"))
}

fn remove_unit(v: &mut Value, name: &str) {
    for s in v["slices"].as_array_mut().unwrap() {
        s["units"]
            .as_array_mut()
            .unwrap()
            .retain(|u| u["unit"] != name);
    }
    v["slices"]
        .as_array_mut()
        .unwrap()
        .retain(|s| !s["units"].as_array().unwrap().is_empty());
}

fn fit_fixture() -> Value {
    fixture(FIT)
}

// ---------------------------------------------------------------------------------------------------------- ALLOW

#[test]
fn ct_dep_26_shipped_presets_and_the_generic_stub_are_unbudgeted_never_a_fit() {
    for rel in [
        "packaging/core/share/presets/empty-core@1.json",
        "packaging/core/share/presets/empty-core@2.json",
        "evidence/bom/generic-x86_64-c7i.16xlarge-dev/dev-generic-c7i-16xlarge@1.json.raw",
    ] {
        let p = ResourcePreset::from_json(&repo(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"));
        assert!(!p.is_budgeted(), "{rel}");
        assert_eq!(p.profile, PlacementProfile::EmptyCore);
        // with or without node facts, and whatever node.toml hosts: not evaluated, never Fits
        for observed in [None, Some(&fsp01())] {
            assert_eq!(
                check_fit(&p, observed, &hosted(&["cp-023", "cp-020"])),
                Ok(FitOutcome::Unbudgeted),
                "{rel}"
            );
        }
    }
}

#[test]
fn ct_dep_26_fit_fixture_fits_fsp01_with_the_expected_sums() {
    let got = fit(&fit_fixture(), Some(&fsp01()), &["cp-023", "cp-020"]).unwrap();
    // the sums, by hand from the fixture: units 16 GiB + workers 2 GiB + baseline 4 GiB + reserves 6.5 GiB
    assert_eq!(
        got,
        FitOutcome::Fits(FitSummary {
            memory_need_bytes: 28 * GIB + 512 * MIB,
            memory_have_bytes: 31989 * MIB,
            memlock_bytes: 516 * MIB,
            registered_pool_bytes: 448 * MIB,
            cpu_quota_milli: 6000,
            cpu_capacity_milli: 6000, // CPUs 2-7: 0-7 online minus the reserved 0-1
            hugepages_2m: 0,
            nic_queues: 0,
        })
    );
    // without node facts, the card's 16 CPUs bound the quota instead
    let FitOutcome::Fits(s) = fit(&fit_fixture(), None, &[]).unwrap() else {
        panic!("not a fit");
    };
    assert_eq!(s.cpu_capacity_milli, 14_000);
}

#[test]
fn ct_dep_26_lb_and_storage_may_share_cpus() {
    let v = fit_fixture();
    let p = parse(&v).unwrap();
    let b = p.budget.as_ref().unwrap();
    let lb = b
        .unit("nv-stx-lb.service")
        .unwrap()
        .allowed_cpus
        .clone()
        .unwrap();
    let st = b
        .unit("nv-stx-storage.service")
        .unwrap()
        .allowed_cpus
        .clone()
        .unwrap();
    assert!(
        lb.cpus().iter().any(|c| st.cpus().contains(c)),
        "harness: no overlap"
    );
    assert!(p.cpu_separation);
    assert!(matches!(
        check_fit(&p, Some(&fsp01()), &[]),
        Ok(FitOutcome::Fits(_))
    ));
}

#[test]
fn ct_dep_26_the_starting_table_fits_16_cpus_and_not_8_online_naming_the_offline_cpus() {
    let v = fixture(TABLE);
    assert!(matches!(fit(&v, None, &[]), Ok(FitOutcome::Fits(_))));
    let mut all16 = fsp01();
    all16.online_cpus = (0..16).collect();
    assert!(matches!(
        fit(&v, Some(&all16), &[]),
        Ok(FitOutcome::Fits(_))
    ));
    let e = unfit(&v, Some(&fsp01()), &[]);
    assert_eq!(rules(&e), [FitRule::R3Cpu], "{e}");
    let subjects: Vec<&str> = e.failures.iter().map(|f| f.subject.as_str()).collect();
    assert_eq!(
        subjects,
        [
            "nv-stx-storage.service allowed_cpus 8-10",
            "nv-stx-lb.service allowed_cpus 11-12",
            "nv-stx-provider@cp-020.service allowed_cpus 15",
        ]
    );
    assert!(e.to_string().contains("offline"), "{e}");
}

/// The shipped budgeted preset (WP-M0-20 task 0): `dev-combined-bf3-b3220@2`, `proposed`, laid out for fsp01's 8
/// online CPUs and bound to the r3 BOM.
fn shipped_at2() -> Value {
    shipped_dev_combined("dev-combined-bf3-b3220@2")
}

/// The shipped budgeted preset `id` (`dev-combined-bf3-b3220@2`, or `@3`: `@2` with storage's open-file cap raised,
/// S5.6-3a-R1).
fn shipped_dev_combined(id: &str) -> Value {
    serde_json::from_str(&repo(&format!("packaging/core/share/presets/{id}.json")))
        .expect("harness: shipped preset is not JSON (NO DATA)")
}

/// ALLOW: the shipped `dev-combined-bf3-b3220@2` and `@3` are budgeted, `proposed` `dev-combined` presets whose card
/// totals are the r3 BOM's (plain JSON, the independent oracle) and that fit fsp01 as the agent sees it under
/// `nr_cpus=8`, hosting CP-020 and CP-023. The sums are by hand: units 16 GiB + workers 2 GiB + baseline 4 GiB + reserves
/// 6.5 GiB = 28.5 GiB of 31,989 MiB; memlock 320 + 196 MiB; CPU quota 6 cores on CPUs 2-7.
#[test]
fn ct_dep_26_the_shipped_8_core_preset_fits_fsp01() {
    for id in ["dev-combined-bf3-b3220@2", "dev-combined-bf3-b3220@3"] {
        shipped_8_core_preset_fits_fsp01(id);
    }
}

fn shipped_8_core_preset_fits_fsp01(id: &str) {
    let v = shipped_dev_combined(id);
    let bom = r3();
    assert_eq!(v["id"], id);
    assert_eq!(v["bom"], bom["bom_digest"]);
    let card = &v["card"];
    assert_eq!(
        card["cpus"],
        json!(format!(
            "0-{}",
            bom["card"]["arm_cores"].as_u64().unwrap() - 1
        ))
    );
    assert_eq!(
        card["ram_bytes"].as_u64(),
        Some(bom["card"]["usable_ram_mib"].as_u64().unwrap() * MIB)
    );
    assert_eq!(
        card["os_memlock_limit_bytes"].as_u64(),
        Some(bom["os"]["memlock_login_shell_kib"].as_u64().unwrap() * 1024)
    );
    assert_eq!(card["hugepages_2m"], bom["os"]["hugepages_total"]);
    let p = parse(&v).unwrap();
    assert!(p.is_budgeted());
    assert_eq!(p.profile, PlacementProfile::DevCombined);
    assert_eq!(v["status"], "proposed", "never presented as measured");
    assert_eq!(
        fit(&v, Some(&fsp01()), &["cp-023", "cp-020"]).unwrap(),
        FitOutcome::Fits(FitSummary {
            memory_need_bytes: 28 * GIB + 512 * MIB,
            memory_have_bytes: 31989 * MIB,
            memlock_bytes: 516 * MIB,
            registered_pool_bytes: 448 * MIB,
            cpu_quota_milli: 6000,
            cpu_capacity_milli: 6000,
            hugepages_2m: 0,
            nic_queues: 0,
        })
    );
    // every unit with a CPU set stays on CPUs 2-7, outside the platform's 0-1
    for u in p.budget.as_ref().unwrap().units() {
        if let Some(c) = &u.allowed_cpus {
            assert!(c.cpus().iter().all(|x| (2..8).contains(x)), "{}", u.unit);
        }
    }
}

// ------------------------------------------------------------------------- S4.27 PR-1: dev-combined-kms @4

const AT4: &str = "dev-combined-bf3-b3220@4";
const KMS: &str = "nv-stx-kms.service";
const CP006: &str = "nv-stx-provider@cp-006.service";

/// Every hosted provider `dev-combined-bf3-b3220@4` budgets: the two `dev-combined` requires and CP-006.
const AT4_HOSTED: [&str; 3] = ["cp-023", "cp-020", "cp-006"];

/// The `memlock_bytes` of `name` in the plain-JSON preset `v`.
fn memlock_of(v: &Value, name: &str) -> u64 {
    let mut v = v.clone();
    unit(&mut v, name)["memlock_bytes"].as_u64().unwrap()
}

/// ALLOW (S4.27 PR-1, SEAM-19 §3.8, INV-DEP-27): the shipped `dev-combined-bf3-b3220@4` is a budgeted, `proposed`
/// `dev-combined-kms` preset whose card totals are the r3 BOM's (plain JSON, the independent oracle) and that fits
/// fsp01 as the agent sees it under `nr_cpus=8` (32 GB, 8 online cores), hosting CP-020, CP-023 and CP-006. Its
/// memlock total is exactly §3.8's 580 MiB: storage 320 + lb 196 + development KMS 64. The sums are by hand: units
/// 16 GiB + KMS 512 MiB + CP-006 256 MiB, + workers 2 GiB + baseline 4 GiB + reserves 6.5 GiB = 29.25 GiB of 31,989 MiB;
/// lb + storage registered pools 448 MiB within the 512 MiB hard cap; CPU quota 6 cores on CPUs 2-7, full, so the two
/// new rows carry no `cpu_quota_milli`.
#[test]
fn s427_the_at4_preset_fits_fsp01_bom_r3_with_a_580_mib_memlock_total() {
    let v = shipped_dev_combined(AT4);
    let bom = r3();
    assert_eq!(v["id"], AT4);
    assert_eq!(v["bom"], bom["bom_digest"]);
    assert_eq!(v["status"], "proposed", "never presented as measured");
    assert_eq!(v["profile"], "dev-combined-kms");
    let card = &v["card"];
    assert_eq!(
        card["ram_bytes"].as_u64(),
        Some(bom["card"]["usable_ram_mib"].as_u64().unwrap() * MIB)
    );
    assert_eq!(
        card["os_memlock_limit_bytes"].as_u64(),
        Some(bom["os"]["memlock_login_shell_kib"].as_u64().unwrap() * 1024)
    );
    assert_eq!(card["hugepages_2m"], bom["os"]["hugepages_total"]);
    // the memlock total, from the plain JSON, unit by unit (the §3.8 split) and in all
    assert_eq!(memlock_of(&v, "nv-stx-storage.service"), 320 * MIB);
    assert_eq!(memlock_of(&v, "nv-stx-lb.service"), 196 * MIB);
    assert_eq!(memlock_of(&v, KMS), 64 * MIB);
    assert_eq!(memlock_of(&v, KMS), 67_108_864);
    let total: u64 = v["slices"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|s| s["units"].as_array().unwrap())
        .map(|u| u["memlock_bytes"].as_u64().unwrap())
        .sum();
    assert_eq!(total, 580 * MIB);
    let p = parse(&v).unwrap();
    assert!(p.is_budgeted());
    assert_eq!(p.profile, PlacementProfile::DevCombinedKms);
    let got = fit(&v, Some(&fsp01()), &AT4_HOSTED).unwrap();
    assert_eq!(
        got,
        FitOutcome::Fits(FitSummary {
            memory_need_bytes: 29 * GIB + 256 * MIB,
            memory_have_bytes: 31989 * MIB,
            memlock_bytes: 580 * MIB,
            registered_pool_bytes: 448 * MIB,
            cpu_quota_milli: 6000,
            cpu_capacity_milli: 6000, // CPUs 2-7: fsp01's 0-7 online minus the reserved 0-1
            hugepages_2m: 0,
            nic_queues: 0,
        })
    );
    let FitOutcome::Fits(s) = got else {
        panic!("not a fit");
    };
    assert!(s.registered_pool_bytes <= REGISTERED_HARD_CAP_BYTES);
    assert!(s.memory_need_bytes <= s.memory_have_bytes);
    // every unit with a CPU set stays on CPUs 2-7, outside the platform's 0-1; the KMS shares CP-020's CPU (§3.8)
    for u in p.budget.as_ref().unwrap().units() {
        if let Some(c) = &u.allowed_cpus {
            assert!(c.cpus().iter().all(|x| (2..8).contains(x)), "{}", u.unit);
        }
    }
    let b = p.budget.as_ref().unwrap();
    assert_eq!(
        b.unit(KMS).unwrap().allowed_cpus,
        b.unit("nv-stx-provider@cp-020.service")
            .unwrap()
            .allowed_cpus
    );
    assert_eq!(b.unit(KMS).unwrap().cpu_quota_milli, None);
    assert_eq!(b.unit(CP006).unwrap().cpu_quota_milli, None);
}

/// ALLOW (S4.27 PR-1, rule 7): the `dev-combined-kms` profile's required processes (`nv-stx-kms` among them) and a
/// hosted CP-006 all have a budget in `@4`, so rule 7 passes with CP-006 hosted alone and beside CP-020 and CP-023,
/// with and without the node's facts.
#[test]
fn s427_rule_7_passes_for_dev_combined_kms_with_cp006_hosted() {
    let v = shipped_dev_combined(AT4);
    for h in [&["cp-006"][..], &AT4_HOSTED[..], &[][..]] {
        for observed in [None, Some(&fsp01())] {
            assert!(
                matches!(fit(&v, observed, h), Ok(FitOutcome::Fits(_))),
                "hosted {h:?}: {:?}",
                fit(&v, observed, h)
            );
        }
    }
}

/// DENY (S4.27 PR-1, rule 7): `@4` without its `nv-stx-kms.service` row is `DEP_PRESET_UNFIT`, because the
/// `dev-combined-kms` profile requires the KMS (fit.rs `required_units`); the one failure names it.
#[test]
fn s427_the_at4_preset_without_the_kms_row_is_unfit() {
    let mut v = shipped_dev_combined(AT4);
    remove_unit(&mut v, KMS);
    let e = unfit(&v, Some(&fsp01()), &AT4_HOSTED);
    assert_eq!(rules(&e), [FitRule::R7Coverage], "{e}");
    assert_eq!(e.failures.len(), 1, "{e}");
    assert_eq!(
        e.failures[0].subject,
        "nv-stx-kms.service (profile dev-combined-kms)"
    );
}

/// DENY (S4.27 PR-1, rule 7, fit.rs `r7_coverage`): `@4` without its CP-006 row, with CP-006 hosted, is
/// `DEP_PRESET_UNFIT` naming the provider's unit. PRESERVE: the same preset with CP-006 not hosted still fits.
#[test]
fn s427_the_at4_preset_without_the_cp006_row_is_unfit_when_cp006_is_hosted() {
    let mut v = shipped_dev_combined(AT4);
    remove_unit(&mut v, CP006);
    let e = unfit(&v, Some(&fsp01()), &AT4_HOSTED);
    assert_eq!(rules(&e), [FitRule::R7Coverage], "{e}");
    assert_eq!(e.failures.len(), 1, "{e}");
    assert_eq!(e.failures[0].subject, CP006);
    let e = unfit(&v, None, &["cp-006"]);
    assert_eq!(e.failures[0].subject, CP006);
    assert!(matches!(
        fit(&v, Some(&fsp01()), &["cp-023", "cp-020"]),
        Ok(FitOutcome::Fits(_))
    ));
}

/// S4.27 PR-1: `@4` is shipped (`packaging/core/share/presets/`, listed: the directory xtask's `SHIPPED_PRESETS`
/// packs from, checked there), validates against `schemas/config/resource-preset.v1.schema.json` and parses, and is
/// `@3` plus exactly two rows: with its id and profile set back and the KMS and CP-006 rows removed, it equals `@3`
/// (plain JSON), so no other row moved.
#[test]
fn s427_the_at4_preset_is_shipped_schema_valid_and_at3_plus_two_rows() {
    let shipped = presets_in("packaging/core/share/presets", ".json");
    assert!(shipped.iter().any(|(id, _)| id == AT4), "{AT4} not shipped");
    let v = shipped_dev_combined(AT4);
    assert_eq!(both(&v), (Ok(()), true));
    let mut back = v.clone();
    back["id"] = json!("dev-combined-bf3-b3220@3");
    back["profile"] = json!("dev-combined");
    remove_unit(&mut back, KMS);
    remove_unit(&mut back, CP006);
    assert_eq!(back, shipped_dev_combined("dev-combined-bf3-b3220@3"));
}

// ---------------------------------------------- XO ruling 23 Nov 2026: lb + storage memlock within 512 MiB (@5)

const AT5: &str = "dev-combined-bf3-b3220@5";
const LB: &str = "nv-stx-lb.service";
const STORAGE: &str = "nv-stx-storage.service";

/// SEAM-09 §8's hard cap on what nv-stx-lb and nv-stx-storage register and pin together: 512 MiB. Written here as a
/// literal, not read from `REGISTERED_HARD_CAP_BYTES`, so a change to the constant cannot move this test with it.
const LB_STORAGE_MEMLOCK_CAP: u64 = 536_870_912;

/// Shipped budgeted presets exempt from the lb + storage memlock cap, by name: immutable revisions (SEAM-19 §5) that
/// predate the XO ruling of 23 November 2026, each at 320 + 196 = 516 MiB, superseded by `@5`. They keep shipping so a
/// card whose `node.toml` names one still starts; nothing on main selects them by default (`empty-core@2`).
const MEMLOCK_CAP_EXEMPT: [&str; 3] = [
    "dev-combined-bf3-b3220@2",
    "dev-combined-bf3-b3220@3",
    "dev-combined-bf3-b3220@4",
];

/// The `memlock_bytes` nv-stx-lb and nv-stx-storage declare together in the plain-JSON preset `v`, `None` when the
/// preset is unbudgeted (no `slices`). A budgeted preset that lacks either row is a failure naming it.
fn lb_storage_memlock(v: &Value) -> Option<u64> {
    v["slices"].as_array()?;
    Some(memlock_of(v, LB) + memlock_of(v, STORAGE))
}

/// XO ruling (23 November 2026; SEAM-09 §8, "hard cap 512 MiB across nv-stx-lb and nv-stx-storage"): every shipped
/// budgeted preset (`packaging/core/share/presets/`, listed, so a preset added later is covered without editing this
/// test; read as shipped, plain JSON) declares at most 512 MiB of memlock for nv-stx-lb plus nv-stx-storage. The
/// exemptions are by name and each must still exceed the cap (DENY: the check refuses them) and still ship, so the
/// test never passes vacuously and an exemption cannot outlive its reason; `@5` must be among the checked.
#[test]
fn every_shipped_dev_bf3_preset_keeps_lb_plus_storage_memlock_within_512_mib() {
    let mut checked = Vec::new();
    let mut exempted = Vec::new();
    for (id, v) in presets_in("packaging/core/share/presets", ".json") {
        let Some(sum) = lb_storage_memlock(&v) else {
            continue; // unbudgeted: no limits
        };
        if MEMLOCK_CAP_EXEMPT.contains(&id.as_str()) {
            assert!(
                sum > LB_STORAGE_MEMLOCK_CAP,
                "{id}: exempt but within the cap ({sum}); drop the exemption"
            );
            assert_eq!(sum, 516 * MIB, "{id}");
            exempted.push(id);
            continue;
        }
        assert!(
            sum <= LB_STORAGE_MEMLOCK_CAP,
            "{id}: nv-stx-lb + nv-stx-storage memlock_bytes {sum} exceeds the SEAM-09 §8 hard cap \
             {LB_STORAGE_MEMLOCK_CAP}"
        );
        checked.push(id);
    }
    assert!(checked.iter().any(|id| id == AT5), "{AT5} in {checked:?}");
    assert_eq!(
        exempted, MEMLOCK_CAP_EXEMPT,
        "every exemption names a shipped budgeted preset"
    );
}

/// ALLOW (XO ruling, 23 November 2026): `@5` fits fsp01 BOM r3 as `@4` does, hosting CP-020, CP-023 and CP-006, with
/// nv-stx-lb at 192 MiB of memlock (registered pool 188 MiB + secret arena 4 MiB) and storage unchanged at 320 MiB, so
/// lb + storage is exactly the 512 MiB hard cap. By hand: memlock 320 + 192 + KMS 64 = 576 MiB; registered pools 256 +
/// 188 = 444 MiB; lb's pool still holds its 32 × 4 MiB = 128 MiB of relay windows (rule 2); memory and CPU as `@4`.
#[test]
fn the_at5_preset_fits_fsp01_with_lb_plus_storage_memlock_at_512_mib() {
    let v = shipped_dev_combined(AT5);
    let bom = r3();
    assert_eq!(v["id"], AT5);
    assert_eq!(v["bom"], bom["bom_digest"]);
    assert_eq!(v["status"], "proposed", "never presented as measured");
    assert_eq!(v["profile"], "dev-combined-kms");
    assert_eq!(memlock_of(&v, STORAGE), 320 * MIB);
    assert_eq!(memlock_of(&v, LB), 192 * MIB);
    assert_eq!(memlock_of(&v, LB), 201_326_592);
    assert_eq!(lb_storage_memlock(&v), Some(LB_STORAGE_MEMLOCK_CAP));
    let mut w = v.clone();
    let lb = unit(&mut w, LB);
    assert_eq!(lb["registered"]["pool_bytes"].as_u64(), Some(188 * MIB));
    assert_eq!(
        lb["registered"]["secret_arena_bytes"].as_u64(),
        Some(4 * MIB)
    );
    let windows = lb["registered"]["concurrent_windows"].as_u64().unwrap()
        * lb["registered"]["bytes_per_window"].as_u64().unwrap();
    assert_eq!(windows, 128 * MIB);
    assert!(windows <= 188 * MIB);
    assert_eq!(
        fit(&v, Some(&fsp01()), &AT4_HOSTED).unwrap(),
        FitOutcome::Fits(FitSummary {
            memory_need_bytes: 29 * GIB + 256 * MIB,
            memory_have_bytes: 31989 * MIB,
            memlock_bytes: 576 * MIB,
            registered_pool_bytes: 444 * MIB,
            cpu_quota_milli: 6000,
            cpu_capacity_milli: 6000,
            hugepages_2m: 0,
            nic_queues: 0,
        })
    );
    // DENY (rule 2): lowering lb's memlock to 192 MiB without trimming its pool is refused (memlock must equal pool +
    // arena), which is why the pool moved by the same 4 MiB
    let mut bad = v.clone();
    unit(&mut bad, LB)["registered"]["pool_bytes"] = json!(192 * MIB);
    let e = unfit(&bad, Some(&fsp01()), &AT4_HOSTED);
    assert_eq!(rules(&e), [FitRule::R2Memlock], "{e}");
}

/// XO ruling (23 November 2026): `@5` is shipped, schema-valid and `@4` with exactly two values moved: nv-stx-lb's
/// `memlock_bytes` (196 → 192 MiB) and its registered `pool_bytes` (192 → 188 MiB). With its id and those two set
/// back it equals `@4` (plain JSON), so no other row moved; `@4` keeps shipping byte-identical (SEAM-19 §5).
#[test]
fn the_at5_preset_is_at4_with_only_the_lb_pool_and_memlock_trimmed() {
    let shipped = presets_in("packaging/core/share/presets", ".json");
    assert!(shipped.iter().any(|(id, _)| id == AT5), "{AT5} not shipped");
    assert!(shipped.iter().any(|(id, _)| id == AT4), "{AT4} not shipped");
    let v = shipped_dev_combined(AT5);
    assert_eq!(both(&v), (Ok(()), true));
    let mut back = v.clone();
    back["id"] = json!(AT4);
    let lb = unit(&mut back, LB);
    lb["memlock_bytes"] = json!(196 * MIB);
    lb["registered"]["pool_bytes"] = json!(192 * MIB);
    assert_eq!(back, shipped_dev_combined(AT4));
}

/// S5.6-3a-R1: storage's derived open-file need, `nv_stx_storage::nofile::NEED` (65,536 request path + 2 × 56 lb
/// sessions + 16 C4 peer sessions + 1,024 reserve). A mirror: this crate cannot see the storage service (layering), so
/// storage's own test `nofile::tests::s56_3ar1_the_preset_fit_mirror_equals_need` reads this line and asserts it equals
/// `NEED`; neither number drifts alone.
const STORAGE_NOFILE_NEED: u64 = 66_688;

/// Shipped budgeted presets exempt from the storage open-file check, by name.
const NOFILE_EXEMPT: [&str; 1] = [
    // superseded by @3; its NOFILE gap is noted in the PR body
    "dev-combined-bf3-b3220@2",
];

/// The generic c7i evidence presets exempt from the storage open-file check, by name: published evidence, superseded
/// by `@4`; their users moved (`@1`/`@2` carry no budget, so their users needed no move), or, for `@3`, the S1.20 kit
/// that selects it is moved by its owner.
const GENERIC_NOFILE_EXEMPT: [&str; 3] = [
    "dev-generic-c7i-16xlarge@1",
    "dev-generic-c7i-16xlarge@2",
    "dev-generic-c7i-16xlarge@3",
];

const GENERIC_DIR: &str = "evidence/bom/generic-x86_64-c7i.16xlarge-dev";

/// The `nofile_max` a preset (plain JSON) gives `nv-stx-storage.service`: `None` when the preset is unbudgeted (no
/// `slices`); a budgeted preset without a storage cap is a failure naming it.
fn storage_nofile_cap(v: &Value) -> Option<u64> {
    let slices = v["slices"].as_array()?;
    let id = v["id"].as_str().expect("harness: preset id");
    Some(
        slices
            .iter()
            .flat_map(|s| s["units"].as_array().into_iter().flatten())
            .find(|u| u["unit"] == "nv-stx-storage.service")
            .and_then(|u| u["nofile_max"].as_u64())
            .unwrap_or_else(|| {
                panic!("{id}: a budgeted preset with no nv-stx-storage.service nofile_max")
            }),
    )
}

/// Lists `dir` (relative to the repository) and returns `(id, preset)` for every file ending in `suffix`.
fn presets_in(dir: &str, suffix: &str) -> Vec<(String, Value)> {
    let dir = format!("{}/../../{dir}", env!("CARGO_MANIFEST_DIR"));
    let mut out = Vec::new();
    for entry in std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("harness: {dir} unreadable (NO DATA): {e}"))
    {
        let path = entry.unwrap().path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if !name.ends_with(suffix) || name.starts_with("bom") {
            continue;
        }
        let v: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap())
            .unwrap_or_else(|e| panic!("harness: {} is not JSON (NO DATA): {e}", path.display()));
        let id = v["id"].as_str().expect("harness: preset id").to_owned();
        out.push((id, v));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// S5.6-3a-R1 (a): every SHIPPED budgeted preset (`packaging/core/share/presets/`, read as shipped, plain JSON) and
/// every generic c7i evidence preset (`evidence/bom/generic-x86_64-c7i.16xlarge-dev/`, which the bed and bench kits
/// install) caps `nv-stx-storage.service` at `nofile_max` ≥ storage's derived need, so storage never starts under a
/// preset below the fd budget it is sized for. Both directories are listed, so a preset added later is covered without
/// editing this test; unbudgeted presets (no `slices`: `empty-core@1`, `@2`) have no cap to check. Generic `@4`
/// (storage `nofile_max` 69,632) supersedes `@3` (65,536): XO ruling of 22 November 2026, fold into #3684. The
/// exemptions are by name and must each still exist, so the test never passes vacuously.
#[test]
fn s56_3ar1_every_shipped_budgeted_preset_fits_storage_nofile_need() {
    let mut checked = Vec::new();
    let mut exempted = Vec::new();
    let mut generic_exempted = Vec::new();
    let shipped = presets_in("packaging/core/share/presets", ".json");
    let generic = presets_in(GENERIC_DIR, ".json.raw");
    for (id, v) in shipped.iter().chain(&generic) {
        if GENERIC_NOFILE_EXEMPT.contains(&id.as_str()) {
            generic_exempted.push(id.clone());
            continue;
        }
        let Some(cap) = storage_nofile_cap(v) else {
            continue; // unbudgeted: no caps
        };
        if NOFILE_EXEMPT.contains(&id.as_str()) {
            exempted.push(id.clone());
            continue;
        }
        assert!(
            STORAGE_NOFILE_NEED <= cap,
            "{id}: storage nofile_max {cap} is below storage's derived need {STORAGE_NOFILE_NEED}"
        );
        checked.push(id.clone());
    }
    checked.sort();
    // never vacuous: dev-combined @3 and generic @4 are checked, and every exemption names a preset still on disk
    for must in ["dev-combined-bf3-b3220@3", "dev-generic-c7i-16xlarge@4"] {
        assert!(checked.iter().any(|id| id == must), "{must} in {checked:?}");
    }
    assert_eq!(
        exempted, NOFILE_EXEMPT,
        "every exemption names a shipped budgeted preset"
    );
    assert_eq!(
        generic_exempted, GENERIC_NOFILE_EXEMPT,
        "every generic exemption names a preset still in {GENERIC_DIR}"
    );
    // generic @4 is @3 with only the storage cap raised, to dev-combined-bf3-b3220@3's value
    let at4: Value = serde_json::from_str(&repo(GENERIC_AT4)).unwrap();
    assert_eq!(at4["id"], "dev-generic-c7i-16xlarge@4");
    assert_eq!(storage_nofile_cap(&at4), Some(69_632));
    let mut at3: Value = serde_json::from_str(&repo(GENERIC_AT3)).unwrap();
    let at3_cap = storage_nofile_cap(&at3);
    assert_eq!(at3_cap, Some(65_536));
    assert!(
        at3_cap < Some(STORAGE_NOFILE_NEED),
        "the reason for @4: {at3_cap:?}"
    );
    at3["id"] = at4["id"].clone();
    unit(&mut at3, "nv-stx-storage.service")["nofile_max"] = json!(69_632);
    assert_eq!(
        at3, at4,
        "@4 differs from @3 in id and storage nofile_max only"
    );
}

const GENERIC_AT4: &str =
    "evidence/bom/generic-x86_64-c7i.16xlarge-dev/dev-generic-c7i-16xlarge@4.json.raw";

const GENERIC_AT3: &str =
    "evidence/bom/generic-x86_64-c7i.16xlarge-dev/dev-generic-c7i-16xlarge@3.json.raw";

/// The c7i.16xlarge bench host as nv-stx-storage read it (the independent oracle, never the preset): its q114 startup
/// line on nvstx-bench-x86 (S1.18 B2 rerun, 15 November 2026) gives the usable CPUs and `/proc/meminfo` MemTotal.
fn c7i_16xlarge() -> Observed {
    let log = repo("evidence/runs/s118-b2-x86-20261115-rerun/host/out/ready-storage.log");
    let line = log
        .lines()
        .find(|l| l.contains("q114: GET pool and sessions by host size class"))
        .expect("harness: no q114 line in the storage log (NO DATA)");
    let v: Value = serde_json::from_str(&line[line.find('{').unwrap()..]).unwrap();
    let cpus = usize::try_from(v["f"]["cpus"].as_u64().unwrap()).unwrap();
    Observed {
        ram_bytes: v["f"]["mem_kib"].as_u64().unwrap() * 1024,
        online_cpus: (0..cpus).collect(),
    }
}

/// ALLOW (S1.20 task 6, XO ruling of 18 November 2026): `dev-generic-c7i-16xlarge@3`, bound to BOM r2, carries the
/// SEAM-19 §3.8 per-unit budgets and fits the c7i.16xlarge host (64 CPUs, MemTotal 129,784,912 KiB) as the agent
/// sees it, with node-generic.toml's empty `[providers] hosted`. The sums are by hand: units 16 GiB + workers 2 GiB
/// + baseline 4 GiB + reserves 6.5 GiB = 28.5 GiB; CPU quota 4 + 1 + 4 + 2 + 1 cores on CPUs 2-63.
#[test]
fn ct_dep_26_the_generic_c7i_preset_at3_fits_the_c7i_16xlarge() {
    let v: Value = serde_json::from_str(&repo(GENERIC_AT3)).unwrap();
    let bom: Value = serde_json::from_str(&repo(
        "evidence/bom/generic-x86_64-c7i.16xlarge-dev/bom-r2.json.raw",
    ))
    .unwrap();
    let host = c7i_16xlarge();
    assert_eq!(host.online_cpus.len(), 64, "harness: not the c7i.16xlarge");
    assert_eq!(v["id"], "dev-generic-c7i-16xlarge@3");
    assert_eq!(v["bom"], bom["bom_digest"]);
    assert_eq!(v["status"], "proposed", "never presented as measured");
    assert_eq!(v["card"]["cpus"], "0-63");
    assert_eq!(v["card"]["ram_bytes"].as_u64(), Some(host.ram_bytes));
    let p = parse(&v).unwrap();
    assert!(p.is_budgeted());
    assert_eq!(p.profile, PlacementProfile::DevCombined);
    // the kit's five units carry the shipped dev-combined-bf3-b3220@2 memory budgets (SEAM-19 §3.8)
    let shipped = parse(&shipped_at2()).unwrap();
    for name in [
        "nv-stx-agent.service",
        "nv-stx-tikv.service",
        "nv-stx-pd.service",
        "nv-stx-storage.service",
        "nv-stx-lb.service",
    ] {
        let (a, b) = (
            p.budget.as_ref().unwrap().unit(name).unwrap(),
            shipped.budget.as_ref().unwrap().unit(name).unwrap(),
        );
        assert_eq!(
            (a.memory_high_bytes, a.memory_max_bytes),
            (b.memory_high_bytes, b.memory_max_bytes),
            "{name}"
        );
    }
    assert_eq!(
        check_fit(&p, Some(&host), &[]).unwrap(),
        FitOutcome::Fits(FitSummary {
            memory_need_bytes: 28 * GIB + 512 * MIB,
            memory_have_bytes: 129_784_912 * 1024,
            memlock_bytes: 0,
            registered_pool_bytes: 0,
            cpu_quota_milli: 12_000,
            cpu_capacity_milli: 62_000,
            hugepages_2m: 0,
            nic_queues: 0,
        })
    );
}

/// DENY: the same preset on a smaller host (8 CPUs, 16 GiB, a c7i.2xlarge's shape) is `DEP_PRESET_UNFIT`, naming
/// memory (28.5 GiB > 16 GiB) and CPU (12 cores of quota > the 6 CPUs outside the reserved 0-1).
#[test]
fn ct_dep_26_the_generic_c7i_preset_at3_is_unfit_on_a_smaller_host() {
    let p = ResourcePreset::from_json(&repo(GENERIC_AT3)).unwrap();
    let small = Observed {
        ram_bytes: 16 * GIB,
        online_cpus: (0..8).collect(),
    };
    let e = check_fit(&p, Some(&small), &[]).expect_err("the preset was admitted");
    assert_eq!(e.code(), nv_stx_errors::dep::DEP_PRESET_UNFIT);
    assert_eq!(rules(&e), [FitRule::R1Memory, FitRule::R3Cpu], "{e}");
    let r1 = &e.failures[0];
    assert_eq!(
        (r1.need, r1.have),
        (Some(28 * GIB + 512 * MIB), Some(16 * GIB))
    );
}

/// DENY: the same shipped preset is refused with `DEP_PRESET_UNFIT` on a node that cannot hold it: 6 online CPUs
/// (rule 3, naming the offline CPUs of nv-stx-lb and CP-020) and 24 GiB of RAM (rule 1).
#[test]
fn ct_dep_26_the_shipped_8_core_preset_is_refused_on_a_smaller_node() {
    let v = shipped_at2();
    let mut six = fsp01();
    six.online_cpus = (0..6).collect();
    let e = unfit(&v, Some(&six), &["cp-023", "cp-020"]);
    assert!(e.breaks(FitRule::R3Cpu), "{e}");
    let text = e.to_string();
    for n in [
        "nv-stx-lb.service allowed_cpus 6-7",
        "nv-stx-provider@cp-020.service allowed_cpus 7",
        "offline",
    ] {
        assert!(text.contains(n), "{n:?} not in: {e}");
    }
    let mut small = fsp01();
    small.ram_bytes = 24 * GIB;
    let e = unfit(&v, Some(&small), &["cp-023", "cp-020"]);
    assert_eq!(rules(&e), [FitRule::R1Memory], "{e}");
}

/// The independent oracle: every fixture's card totals are the values the committed r3 BOM records (read as plain
/// JSON), and each fixture binds that BOM by its recorded digest.
#[test]
fn ct_dep_26_fixture_card_totals_equal_the_r3_bom() {
    let bom = r3();
    let cores = bom["card"]["arm_cores"].as_u64().unwrap();
    let memlock = bom["os"]["memlock_login_shell_kib"].as_u64().unwrap() * 1024;
    for id in [FIT, TABLE] {
        let v = fixture(id);
        let card = &v["card"];
        assert_eq!(v["bom"], bom["bom_digest"], "{id}");
        assert_eq!(card["cpus"], json!(format!("0-{}", cores - 1)), "{id}");
        assert_eq!(
            card["ram_bytes"].as_u64(),
            Some(bom["card"]["usable_ram_mib"].as_u64().unwrap() * MIB),
            "{id}"
        );
        assert_eq!(
            card["os_memlock_limit_bytes"].as_u64(),
            Some(memlock),
            "{id}"
        );
        assert!(
            card["registered_memory_ceiling_bytes"].as_u64().unwrap() <= memlock,
            "{id}"
        );
        assert_eq!(card["hugepages_2m"], bom["os"]["hugepages_total"], "{id}");
        // and the parser reads them as written
        let p = parse(&v).unwrap();
        let c = &p.budget.as_ref().unwrap().card;
        assert_eq!(u64::try_from(c.cpus.cpus().len()).unwrap(), cores);
        assert_eq!(c.os_memlock_limit_bytes, memlock);
    }
}

// ----------------------------------------------------------------------------------------------------------- DENY

#[test]
fn ct_dep_26_r1_memory_over_ram_is_refused() {
    let mut tikv = fit_fixture();
    unit(&mut tikv, "nv-stx-tikv.service")["memory_max_bytes"] = json!(20 * GIB);
    let e = unfit(&tikv, Some(&fsp01()), &[]);
    assert_eq!(rules(&e), [FitRule::R1Memory], "{e}");
    assert_eq!(e.failures[0].have, Some(31989 * MIB));

    let mut reserves = fit_fixture();
    reserves["reserves"]["kernel_and_page_cache_bytes"] = json!(20 * GIB);
    assert_eq!(rules(&unfit(&reserves, None, &[])), [FitRule::R1Memory]);

    // the node shows less RAM than the card total: the smaller bounds the sum
    let mut small = fsp01();
    small.ram_bytes = 16 * GIB;
    let e = unfit(&fit_fixture(), Some(&small), &[]);
    assert_eq!(rules(&e), [FitRule::R1Memory]);
    assert_eq!(e.failures[0].have, Some(16 * GIB));
}

#[test]
fn ct_dep_26_r1_sums_at_the_integer_bound_fail_the_rule_and_never_wrap() {
    let mut v = fit_fixture();
    for s in v["slices"].as_array_mut().unwrap() {
        for u in s["units"].as_array_mut().unwrap() {
            u["memory_high_bytes"] = json!(0);
            u["memory_max_bytes"] = json!(MAX_SAFE_INTEGER);
        }
    }
    v["reserves"]["kernel_and_page_cache_bytes"] = json!(MAX_SAFE_INTEGER);
    v["platform_baseline"]["memory_bytes"] = json!(MAX_SAFE_INTEGER);
    let e = unfit(&v, None, &[]);
    assert!(e.breaks(FitRule::R1Memory), "{e}");
    let need = e.failures[0].need.unwrap();
    assert!(need > 9 * MAX_SAFE_INTEGER, "{need}");
    // one past the bound, and u64::MAX, are refused by the parser before any sum
    for n in [json!(MAX_SAFE_INTEGER + 1), json!(u64::MAX)] {
        let mut v = fit_fixture();
        unit(&mut v, "nv-stx-tikv.service")["memory_max_bytes"] = n;
        assert!(matches!(parse(&v), Err(PresetFileError::Invalid(_))));
    }
}

#[test]
fn ct_dep_26_r2_memlock_rules_are_each_refused() {
    let mut cases: Vec<(&str, Value)> = Vec::new();
    let mut v = fit_fixture();
    unit(&mut v, "nv-stx-storage.service")["memlock_bytes"] = json!(320 * MIB + 1);
    cases.push(("memlock != pool + arena", v));
    let mut v = fit_fixture();
    let s = unit(&mut v, "nv-stx-storage.service");
    s["registered"]["pool_bytes"] = json!(384 * MIB);
    s["memlock_bytes"] = json!(448 * MIB);
    cases.push(("lb + storage pools 576 MiB over the hard cap", v));
    let mut v = fit_fixture();
    v["card"]["os_memlock_limit_bytes"] = json!(256 * MIB);
    cases.push(("storage memlock over the OS limit", v));
    let mut v = fit_fixture();
    v["card"]["registered_memory_ceiling_bytes"] = json!(512 * MIB);
    cases.push(("Σ memlock 516 MiB over the ceiling", v));
    let mut v = fit_fixture();
    unit(&mut v, "nv-stx-lb.service")
        .as_object_mut()
        .unwrap()
        .remove("registered");
    cases.push(("lb memlock without a registered pool", v));
    let mut v = fit_fixture();
    unit(&mut v, "nv-stx-lb.service")["registered"]["concurrent_windows"] = json!(64);
    cases.push(("lb pool below 64 windows × 4 MiB", v));
    for (name, v) in cases {
        let e = unfit(&v, Some(&fsp01()), &[]);
        assert_eq!(rules(&e), [FitRule::R2Memlock], "{name}: {e}");
        assert_eq!(e.failures.len(), 1, "{name}: {e}");
    }
    assert_eq!(REGISTERED_HARD_CAP_BYTES, 512 * MIB);
}

#[test]
fn ct_dep_26_r3_cpu_rules_are_each_refused() {
    let mut cases: Vec<(&str, Value, &str)> = Vec::new();
    let mut v = fit_fixture();
    unit(&mut v, "nv-stx-storage.service")["allowed_cpus"] = json!("0,5-6");
    cases.push((
        "storage on reserved CPU 0",
        v,
        "nv-stx-storage.service allowed_cpus 0",
    ));
    let mut v = fit_fixture();
    unit(&mut v, "nv-stx-provider@cp-020.service")["cpu_quota_milli"] = json!(501);
    cases.push(("Σ quota 6001 over 6000", v, "Σ cpu_quota_milli"));
    let mut v = fit_fixture();
    unit(&mut v, "nv-stx-storage.service")["allowed_cpus"] = json!("4-6");
    cases.push((
        "storage on the PD core",
        v,
        "nv-stx-storage.service and nv-stx-pd.service share CPUs 4",
    ));
    let mut v = fit_fixture();
    unit(&mut v, "nv-stx-lb.service")["nic_queues"] = json!(8);
    cases.push(("nic_queues with no card total", v, "Σ nic_queues"));
    let mut v = fit_fixture();
    v["card"]["nic_queues"] = json!(4);
    unit(&mut v, "nv-stx-lb.service")["nic_queues"] = json!(8);
    cases.push(("nic_queues over the card total", v, "Σ nic_queues"));
    let mut v = fit_fixture();
    unit(&mut v, "nv-stx-lb.service")["irq_cpus"] = json!("16");
    cases.push(("irq_cpus off the card", v, "nv-stx-lb.service irq_cpus 16"));
    for (name, v, subject) in cases {
        let e = unfit(&v, Some(&fsp01()), &[]);
        assert_eq!(rules(&e), [FitRule::R3Cpu], "{name}: {e}");
        assert_eq!(e.failures[0].subject, subject, "{name}: {e}");
    }
    // separation needs the units pinned
    let mut v = fit_fixture();
    unit(&mut v, "nv-stx-lb.service")
        .as_object_mut()
        .unwrap()
        .remove("allowed_cpus");
    let e = unfit(&v, Some(&fsp01()), &[]);
    assert_eq!(
        e.failures[0].subject, "nv-stx-lb.service allowed_cpus",
        "{e}"
    );
    // PRESERVE: the same breach without cpu_separation is no separation failure
    let mut v = fit_fixture();
    v["cpu_separation"] = json!(false);
    unit(&mut v, "nv-stx-storage.service")["allowed_cpus"] = json!("4-6");
    assert!(matches!(
        fit(&v, Some(&fsp01()), &[]),
        Ok(FitOutcome::Fits(_))
    ));
}

#[test]
fn ct_dep_26_r4_hugepages_need_a_qualified_preset() {
    let mut v = fit_fixture();
    v["status"] = json!("measured");
    v["evidence"] = json!("evidence/verification/test-only-measured.json");
    v["card"]["hugepages_2m"] = json!(64);
    unit(&mut v, "nv-stx-storage.service")["hugepages_2m"] = json!(64);
    let e = unfit(&v, Some(&fsp01()), &[]);
    assert_eq!(rules(&e), [FitRule::R4Hugepages], "{e}");
    assert_eq!(e.failures.len(), 1, "{e}");
    // PRESERVE: qualified, within the card's hugepages
    v["status"] = json!("qualified");
    assert!(matches!(
        fit(&v, Some(&fsp01()), &[]),
        Ok(FitOutcome::Fits(_))
    ));
    // DENY: over the hugepages the card records
    v["card"]["hugepages_2m"] = json!(63);
    assert_eq!(rules(&unfit(&v, None, &[])), [FitRule::R4Hugepages]);
}

#[test]
fn ct_dep_26_r5_a_data_role_needs_the_audit_and_recovery_reserves() {
    for member in ["audit_reserve_bytes", "management_recovery_bytes"] {
        let mut v = fit_fixture();
        v["reserves"][member] = json!(0);
        let e = unfit(&v, Some(&fsp01()), &[]);
        assert_eq!(rules(&e), [FitRule::R5Reserves], "{member}: {e}");
        assert_eq!(e.failures[0].subject, format!("reserves.{member}"));
    }
}

#[test]
fn ct_dep_26_r6_the_agent_floors() {
    let mut v = fit_fixture();
    let a = unit(&mut v, "nv-stx-agent.service");
    a["memory_high_bytes"] = json!(32 * MIB);
    a["memory_max_bytes"] = json!(64 * MIB);
    let e = unfit(&v, Some(&fsp01()), &[]);
    assert_eq!(rules(&e), [FitRule::R6Floors], "{e}");
    assert_eq!(e.failures[0].need, Some(128 * MIB));

    let mut v = fit_fixture();
    unit(&mut v, "nv-stx-agent.service")["tasks_max"] = json!(32);
    assert_eq!(rules(&unfit(&v, None, &[])), [FitRule::R6Floors]);

    let mut v = fit_fixture();
    remove_unit(&mut v, "nv-stx-agent.service");
    let e = unfit(&v, None, &[]);
    assert_eq!(rules(&e), [FitRule::R6Floors, FitRule::R7Coverage], "{e}");
}

#[test]
fn ct_dep_26_r7_every_required_and_hosted_process_has_a_budget() {
    let mut v = fit_fixture();
    remove_unit(&mut v, "nv-stx-pd.service");
    let e = unfit(&v, None, &[]);
    assert_eq!(rules(&e), [FitRule::R7Coverage], "{e}");
    assert_eq!(
        e.failures[0].subject,
        "nv-stx-pd.service (profile dev-combined)"
    );

    // cp-023 hosted and required by dev-combined, without a budget: reported once
    let mut v = fit_fixture();
    remove_unit(&mut v, "nv-stx-provider@cp-023.service");
    let e = unfit(&v, None, &["cp-023"]);
    assert_eq!(e.failures.len(), 1, "{e}");
    assert!(
        e.failures[0]
            .subject
            .starts_with("nv-stx-provider@cp-023.service"),
        "{e}"
    );

    // a hosted provider the profile does not require still needs a budget
    let e = unfit(&fit_fixture(), None, &["cp-006"]);
    assert_eq!(rules(&e), [FitRule::R7Coverage]);
    assert_eq!(e.failures[0].subject, "nv-stx-provider@cp-006.service");

    // the storage role's workers
    let mut v = fit_fixture();
    unit(&mut v, "nv-stx-storage.service")
        .as_object_mut()
        .unwrap()
        .remove("worker_pool");
    assert_eq!(rules(&unfit(&v, None, &[])), [FitRule::R7Coverage]);

    // dev-combined-kms adds nv-stx-kms
    let mut v = fit_fixture();
    v["profile"] = json!("dev-combined-kms");
    let e = unfit(&v, None, &[]);
    assert_eq!(
        e.failures[0].subject,
        "nv-stx-kms.service (profile dev-combined-kms)"
    );

    // a profile other than empty-core with no budget at all
    let bare = json!({"schema": "nv-stx.resource-preset.v1", "id": "test-bare@1",
                      "bom": "c2bd9cecdb0b1619f4f294a9ed9af161e515ad2056083b087ee421cf4ceb626a",
                      "profile": "dev-combined"});
    let e = unfit(&bare, None, &[]);
    assert_eq!(rules(&e), [FitRule::R7Coverage], "{e}");
}

#[test]
fn ct_dep_26_every_failure_is_reported_not_only_the_first() {
    let mut v = fit_fixture();
    unit(&mut v, "nv-stx-tikv.service")["memory_max_bytes"] = json!(20 * GIB);
    unit(&mut v, "nv-stx-provider@cp-020.service")["cpu_quota_milli"] = json!(2000);
    v["reserves"]["audit_reserve_bytes"] = json!(0);
    remove_unit(&mut v, "nv-stx-pd.service");
    let e = unfit(&v, Some(&fsp01()), &[]);
    assert_eq!(
        rules(&e),
        [
            FitRule::R1Memory,
            FitRule::R3Cpu,
            FitRule::R5Reserves,
            FitRule::R7Coverage
        ],
        "{e}"
    );
    let text = e.to_string();
    for r in ["rule 1", "rule 3", "rule 5", "rule 7", FIT] {
        assert!(text.contains(r), "{r} missing: {text}");
    }
}

// ----------------------------------------------------------------------------------------- PARSER AND SCHEMA

fn schema() -> Value {
    serde_json::from_str(&repo("schemas/config/resource-preset.v1.schema.json"))
        .expect("harness: the schema is not JSON (NO DATA)")
}

fn resolve<'a>(root: &'a Value, s: &'a Value) -> &'a Value {
    match s.get("$ref").and_then(Value::as_str) {
        Some(r) => &root["$defs"][r.strip_prefix("#/$defs/").expect("only local $defs refs")],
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
            for (k, deps) in s
                .get("dependentRequired")
                .and_then(Value::as_object)
                .into_iter()
                .flatten()
            {
                if o.contains_key(k) {
                    for d in deps.as_array().unwrap() {
                        if !o.contains_key(d.as_str().unwrap()) {
                            return Err(format!("{path}: {k} without {d}"));
                        }
                    }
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
        Some("array") => {
            let a = v.as_array().ok_or(format!("{path}: not an array"))?;
            let n = a.len() as u64;
            if s.get("minItems")
                .and_then(Value::as_u64)
                .is_some_and(|m| n < m)
            {
                return Err(format!("{path}: minItems"));
            }
            if s.get("maxItems")
                .and_then(Value::as_u64)
                .is_some_and(|m| n > m)
            {
                return Err(format!("{path}: maxItems"));
            }
            if let Some(items) = s.get("items") {
                for (i, x) in a.iter().enumerate() {
                    validate(root, items, x, &format!("{path}/{i}"))?;
                }
            }
        }
        Some("string") => {
            let t = v.as_str().ok_or(format!("{path}: not a string"))?;
            let n = t.len() as u64;
            if s.get("minLength")
                .and_then(Value::as_u64)
                .is_some_and(|m| n < m)
            {
                return Err(format!("{path}: minLength"));
            }
            if s.get("maxLength")
                .and_then(Value::as_u64)
                .is_some_and(|m| n > m)
            {
                return Err(format!("{path}: maxLength"));
            }
        }
        Some("integer") => {
            let n = v.as_u64().ok_or(format!("{path}: not an integer"))?;
            if s.get("minimum")
                .and_then(Value::as_u64)
                .is_some_and(|m| n < m)
            {
                return Err(format!("{path}: minimum"));
            }
            if s.get("maximum")
                .and_then(Value::as_u64)
                .is_some_and(|m| n > m)
            {
                return Err(format!("{path}: maximum"));
            }
        }
        Some("boolean") => {
            v.as_bool().ok_or(format!("{path}: not a boolean"))?;
        }
        Some(t) => panic!("harness: the validator does not know type {t}"),
        None if s.get("const").is_none() => panic!("harness: {path} has no type"),
        None => {}
    }
    Ok(())
}

fn both(v: &Value) -> (Result<(), String>, bool) {
    let s = schema();
    (validate(&s, &s, v, ""), parse(v).is_ok())
}

#[test]
fn ct_dep_26_schema_and_parser_accept_the_same_presets() {
    for rel in [
        "packaging/core/share/presets/empty-core@1.json",
        "packaging/core/share/presets/empty-core@2.json",
        "packaging/core/share/presets/dev-combined-bf3-b3220@2.json",
        "packaging/core/share/presets/dev-combined-bf3-b3220@3.json",
        "packaging/core/share/presets/dev-combined-bf3-b3220@4.json",
        "packaging/core/share/presets/dev-combined-bf3-b3220@5.json",
        "evidence/bom/generic-x86_64-c7i.16xlarge-dev/dev-generic-c7i-16xlarge@1.json.raw",
        GENERIC_AT3,
        GENERIC_AT4,
        "schemas/config/fixtures/resource-preset/fit-bf3-8c@1.json",
        "schemas/config/fixtures/resource-preset/starting-table-16c@1.json",
    ] {
        let v: Value = serde_json::from_str(&repo(rel)).unwrap();
        assert_eq!(both(&v), (Ok(()), true), "{rel}");
    }
    // every optional member, once, is declared by both
    let mut v = fit_fixture();
    v["evidence"] = json!("evidence/verification/test-only.json");
    v["status"] = json!("measured");
    v["card"]["nic_queues"] = json!(16);
    v["platform_baseline"]["measurement"] = json!({"cpu_millicores_idle": 120, "method": "cgroup-cpu.stat", "evidence": "evidence/x.json"});
    let lb = unit(&mut v, "nv-stx-lb.service");
    lb["nic_queues"] = json!(8);
    lb["irq_cpus"] = json!("6-7");
    lb["disk_budget_bytes"] = json!(GIB);
    lb["accelerators"] = json!([{"kind": "rdma_qp", "units": 64, "owner_ref": "fn/0000:03:00.0"}]);
    let st = unit(&mut v, "nv-stx-storage.service");
    st["worker_pool"]["per_worker"]["output_bytes"] = json!(MIB);
    st["worker_pool"]["per_worker"]["wall_ms"] = json!(30_000);
    assert_eq!(both(&v), (Ok(()), true));
    assert!(matches!(
        fit(&v, Some(&fsp01()), &[]),
        Ok(FitOutcome::Fits(_))
    ));
}

#[test]
fn ct_dep_26_schema_and_parser_refuse_the_same_shapes() {
    let mut cases: Vec<(&str, Value)> = Vec::new();
    let mut v = fit_fixture();
    v["extra"] = json!(1);
    cases.push(("unknown top-level member", v));
    let mut v = fit_fixture();
    v["card"]["psid"] = json!("MT_0000000884");
    cases.push(("unknown card member", v));
    let mut v = fit_fixture();
    unit(&mut v, "nv-stx-lb.service")["limit_core"] = json!(0);
    cases.push(("unknown unit member", v));
    let mut v = fit_fixture();
    unit(&mut v, "nv-stx-lb.service")["registered"]["pinned"] = json!(0);
    cases.push(("unknown registered member", v));
    let mut v = fit_fixture();
    v.as_object_mut().unwrap().remove("slices");
    cases.push(("a budget block without slices", v));
    let mut v = fit_fixture();
    for k in ["slices", "card", "reserves"] {
        v.as_object_mut().unwrap().remove(k);
    }
    cases.push(("a platform_baseline alone", v));
    let mut v = fit_fixture();
    v["slices"] = json!([]);
    cases.push(("no slices", v));
    let mut v = fit_fixture();
    unit(&mut v, "nv-stx-lb.service")["cpu_weight"] = json!(0);
    cases.push(("cpu_weight 0", v));
    let mut v = fit_fixture();
    unit(&mut v, "nv-stx-lb.service")["io_weight"] = json!(10_001);
    cases.push(("io_weight 10001", v));
    let mut v = fit_fixture();
    v["status"] = json!("verified");
    cases.push(("unknown status", v));
    let mut v = fit_fixture();
    v["profile"] = json!("dev-combined-bf3");
    cases.push(("unknown profile", v));
    let mut v = fit_fixture();
    unit(&mut v, "nv-stx-lb.service")["memlock_bytes"] = json!(MAX_SAFE_INTEGER + 1);
    cases.push(("integer above 2^53-1", v));
    let mut v = fit_fixture();
    unit(&mut v, "nv-stx-lb.service")["memlock_bytes"] = json!(-1);
    cases.push(("negative integer", v));
    let mut v = fit_fixture();
    unit(&mut v, "nv-stx-lb.service")["cpu_quota_milli"] = Value::Null;
    cases.push(("null", v));
    let mut v = fit_fixture();
    unit(&mut v, "nv-stx-lb.service")["registered"]
        .as_object_mut()
        .unwrap()
        .remove("bytes_per_window");
    cases.push(("windows without bytes_per_window", v));
    let mut v = fit_fixture();
    v["platform_baseline"]["services"] = json!(vec!["s"; MAX_BASELINE_SERVICES + 1]);
    cases.push(("65 baseline services", v));
    let mut v = fit_fixture();
    let slices = v["slices"].as_array_mut().unwrap();
    let first = slices[0].clone();
    slices.extend(std::iter::repeat_n(first, MAX_SLICES));
    cases.push(("17 slices", v));
    let mut v = fit_fixture();
    let u = v["slices"][0]["units"][0].clone();
    v["slices"][0]["units"] = json!(vec![u; MAX_UNITS_PER_SLICE + 1]);
    cases.push(("33 units", v));
    let mut v = fit_fixture();
    unit(&mut v, "nv-stx-lb.service")["accelerators"] = json!([{"kind": "gpu", "units": 1}]);
    cases.push(("unknown accelerator kind", v));
    let mut v = fit_fixture();
    v["cpu_separation"] = json!("yes");
    cases.push(("cpu_separation not a boolean", v));
    for (name, v) in cases {
        let (schema_ok, parsed) = both(&v);
        assert!(schema_ok.is_err(), "{name}: the schema accepted it");
        assert!(!parsed, "{name}: the parser accepted it");
    }
}

/// The rules the schema cannot state: its description names each, and the parser refuses each. Each case's
/// structural half passes the schema validator, so the parser is the only line of refusal and is tested as such.
#[test]
fn ct_dep_26_the_parser_enforces_what_the_schema_names_but_cannot_state() {
    let description = schema()["description"].as_str().unwrap().to_owned();
    let mut cases: Vec<(&str, &str, Value)> = Vec::new();
    let mut v = fit_fixture();
    unit(&mut v, "nv-stx-lb.service")["memory_high_bytes"] = json!(2 * GIB + 1);
    cases.push((
        "memory_high > memory_max",
        "memory_high_bytes <= memory_max_bytes",
        v,
    ));
    let mut v = fit_fixture();
    unit(&mut v, "nv-stx-storage.service")["worker_pool"]["warm_workers"] = json!(9);
    cases.push(("warm > max", "warm_workers <= max_workers", v));
    let mut v = fit_fixture();
    let u = v["slices"][0]["units"][0].clone();
    v["slices"][1]["units"].as_array_mut().unwrap().push(u);
    cases.push((
        "a unit budgeted twice",
        "unique slice names and unit names",
        v,
    ));
    let mut v = fit_fixture();
    let s = v["slices"][0].clone();
    v["slices"].as_array_mut().unwrap().push(s);
    cases.push((
        "a slice budgeted twice",
        "unique slice names and unit names",
        v,
    ));
    let mut v = fit_fixture();
    unit(&mut v, "nvstx-dev.slice")["unit"] = json!("nvstx-meta.slice");
    cases.push(("a slice unit in another slice", "sits in its own slice", v));
    let mut v = fit_fixture();
    unit(&mut v, "nv-stx-lb.service")["allowed_cpus"] = json!("7-6");
    cases.push(("a descending CPU list", "ascending without overlap", v));
    let mut v = fit_fixture();
    v["card"]["cpus"] = json!("0-1024");
    cases.push(("a CPU at 1024", "below 1024", v));
    let mut v = fit_fixture();
    v["evidence"] = json!("evidence/x.json");
    cases.push((
        "evidence on a proposed preset",
        "evidence present exactly when",
        v,
    ));
    let mut v = fit_fixture();
    v["status"] = json!("qualified");
    cases.push((
        "qualified without evidence",
        "evidence present exactly when",
        v,
    ));
    let mut v = fit_fixture();
    unit(&mut v, "nv-stx-lb.service")["unit"] = json!("nv-stx-LB.service");
    cases.push(("an upper-case unit name (pattern)", "", v));
    let mut v = fit_fixture();
    v["id"] = json!("fit-bf3-8c@0");
    cases.push(("revision 0 (pattern)", "", v));
    for (name, rule, v) in cases {
        assert!(
            description.contains(rule),
            "{name}: the description does not name {rule:?}"
        );
        let s = schema();
        assert_eq!(
            validate(&s, &s, &v, ""),
            Ok(()),
            "{name}: harness: not structural"
        );
        assert!(parse(&v).is_err(), "{name}: the parser accepted it");
    }
    // a duplicate key, which serde_json's Value cannot even hold: refused by the parser at any depth
    assert!(description.contains("no duplicate key at any depth"));
    let text = repo("schemas/config/fixtures/resource-preset/fit-bf3-8c@1.json");
    for (from, to) in [
        (
            "\"profile\": \"dev-combined\",",
            "\"profile\": \"dev-combined\", \"profile\": \"empty-core\",",
        ),
        (
            "\"tasks_max\": 64,",
            "\"tasks_max\": 64, \"tasks_max\": 640,",
        ),
    ] {
        assert!(text.contains(from), "harness: {from}");
        let dup = text.replacen(from, to, 1);
        assert!(
            serde_json::from_str::<Value>(&dup).is_ok(),
            "harness: not JSON"
        );
        assert!(matches!(
            ResourcePreset::from_json(&dup),
            Err(PresetFileError::Syntax(_))
        ));
    }
}

#[test]
fn ct_dep_26_the_schema_declares_exactly_the_parsers_members_and_bounds() {
    let s = schema();
    let keys = |o: &Value| -> Vec<String> {
        let mut k: Vec<String> = o["properties"]
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        k.sort();
        k
    };
    assert_eq!(
        keys(&s),
        [
            "bom",
            "card",
            "cpu_separation",
            "evidence",
            "id",
            "platform_baseline",
            "profile",
            "reserves",
            "schema",
            "slices",
            "status"
        ]
    );
    let d = &s["$defs"];
    assert_eq!(
        keys(&d["card"]),
        [
            "cpus",
            "hugepages_2m",
            "nic_queues",
            "os_memlock_limit_bytes",
            "ram_bytes",
            "registered_memory_ceiling_bytes"
        ]
    );
    assert_eq!(
        keys(&d["unit"]),
        [
            "accelerators",
            "allowed_cpus",
            "cpu_quota_milli",
            "cpu_weight",
            "disk_budget_bytes",
            "hugepages_2m",
            "io_weight",
            "irq_cpus",
            "memlock_bytes",
            "memory_high_bytes",
            "memory_max_bytes",
            "nic_queues",
            "nofile_max",
            "registered",
            "tasks_max",
            "unit",
            "worker_pool"
        ]
    );
    assert_eq!(
        keys(&d["registered"]),
        [
            "bytes_per_window",
            "concurrent_windows",
            "pool_bytes",
            "repair_reserve_bytes",
            "secret_arena_bytes",
            "transform_scratch_bytes"
        ]
    );
    assert_eq!(
        keys(&d["reserves"]),
        [
            "audit_reserve_bytes",
            "kernel_and_page_cache_bytes",
            "management_recovery_bytes"
        ]
    );
    assert_eq!(
        keys(&d["platform_baseline"]),
        ["measurement", "memory_bytes", "reserved_cpus", "services"]
    );
    let profiles: Vec<&str> = s["properties"]["profile"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let ids: Vec<&str> = PlacementProfile::ALL.iter().map(|p| p.id()).collect();
    assert_eq!(profiles, ids);
    assert_eq!(d["u64"]["maximum"].as_u64(), Some(MAX_SAFE_INTEGER));
    assert_eq!(
        s["properties"]["slices"]["maxItems"].as_u64(),
        Some(MAX_SLICES as u64)
    );
    assert_eq!(
        d["slice"]["properties"]["units"]["maxItems"].as_u64(),
        Some(MAX_UNITS_PER_SLICE as u64)
    );
    assert_eq!(
        d["platform_baseline"]["properties"]["services"]["maxItems"].as_u64(),
        Some(MAX_BASELINE_SERVICES as u64)
    );
}
