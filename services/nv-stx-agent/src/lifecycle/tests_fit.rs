//! CT-DEP-26 (agent half; SEAM-19 §3.8, §3.12): the preset fit check at the preflight call site, and the online-CPU
//! probe it reads. PRESERVE: the shipped default (`empty-core@2`) is unbudgeted and needs no node fact. ALLOW: a
//! fitting budgeted preset passes on fsp01's facts. DENY: an unfit preset stops the start with 78 and
//! `DEP_PRESET_UNFIT`, naming the rule; a budgeted preset whose node facts are unknowable stops with 78.
//!
//! fsp01's online CPUs come from the committed capture of 4 November 2026 (`nr_cpus=8`,
//! `evidence/runs/dcr-13-fsp01-reboot-20261104/`) and its RAM from the r3 BOM, never from a value typed here.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test module; SEAM-01 §3.11

use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use nv_stx_config::bootstrap::PresetRef;
use nv_stx_config::preset::FitOutcome;
use serde_json::{Value, json};

use super::preset::{FACT_MEM_TOTAL, FACT_ONLINE_CPUS, fit, resolve};
use super::probe::{PlatformProber, ProbeError};
use super::{EX_CONFIG, StartupError};

const R3: &str = "c2bd9cecdb0b1619f4f294a9ed9af161e515ad2056083b087ee421cf4ceb626a";

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(rel: &str) -> String {
    std::fs::read_to_string(repo().join(rel))
        .unwrap_or_else(|e| panic!("harness: {rel} unreadable (NO DATA): {e}"))
}

/// A fresh, empty temp directory, unique per call.
fn temp(tag: &str) -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let p = std::env::temp_dir().join(format!(
        "nvstx-fit-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn put(root: &Path, rel: &str, bytes: &[u8]) {
    let p = root.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, bytes).unwrap();
}

/// The `=== cpu_online` value of the committed fsp01 capture (plain text search).
fn captured_online() -> String {
    let t =
        read("evidence/runs/dcr-13-fsp01-reboot-20261104/eight-core-check-after-reboot-a.txt.raw");
    let after = t
        .split_once("=== cpu_online\n")
        .expect("harness: no cpu_online block (NO DATA)")
        .1;
    after.lines().next().unwrap().to_owned()
}

/// A node root with fsp01's MemTotal (the r3 BOM's usable RAM, in kB) and, when given, its online CPUs.
fn node_root(tag: &str, online: Option<&str>) -> PathBuf {
    let bom: Value =
        serde_json::from_str(&read("evidence/bom/bf3-b3220-fsp01-dev-r3/bom.json.raw")).unwrap();
    let kib = bom["card"]["usable_ram_mib"].as_u64().unwrap() * 1024;
    let r = temp(tag);
    put(
        &r,
        "proc/meminfo",
        format!("MemTotal:       {kib} kB\nMemFree: 1 kB\n").as_bytes(),
    );
    if let Some(o) = online {
        put(
            &r,
            "sys/devices/system/cpu/online",
            format!("{o}\n").as_bytes(),
        );
    }
    r
}

/// A share directory holding one preset (as `presets/<id>.json`) and the shipped r3 BOM it binds.
fn share_with(preset: &Value) -> (PathBuf, PresetRef) {
    let id = preset["id"].as_str().unwrap();
    let (name, rev) = id.split_once('@').unwrap();
    let dir = temp("share");
    put(
        &dir,
        &format!("presets/{id}.json"),
        preset.to_string().as_bytes(),
    );
    put(
        &dir,
        &format!("bom/{R3}.json"),
        read(&format!("packaging/core/share/bom/{R3}.json")).as_bytes(),
    );
    let r = PresetRef {
        name: name.into(),
        revision: NonZeroU32::new(rev.parse().unwrap()).unwrap(),
    };
    (dir, r)
}

fn fixture(id: &str) -> Value {
    serde_json::from_str(&read(&format!(
        "schemas/config/fixtures/resource-preset/{id}.json"
    )))
    .unwrap()
}

fn hosted() -> Vec<String> {
    vec!["cp-023".to_owned()]
}

/// The fit step as the preflight runs it: resolve the preset from the share, then [`fit`] under `node`.
fn preflight_fit(preset: &Value, node: &Path) -> Result<FitOutcome, StartupError> {
    let (share, r) = share_with(preset);
    let resolved = resolve(&share, &r).unwrap_or_else(|e| panic!("exit 78: {e}"));
    let out = fit(
        &resolved.preset,
        &PlatformProber::uninjected_for_test(node),
        &hosted(),
    );
    let _ = std::fs::remove_dir_all(share);
    out
}

#[test]
fn online_cpus_reads_the_one_list_or_is_unreadable() {
    let r = temp("online");
    let p = PlatformProber::uninjected_for_test(&r);
    assert_eq!(p.online_cpus(), Err(ProbeError::Absent));
    put(
        &r,
        "sys/devices/system/cpu/online",
        format!("{}\n", captured_online()).as_bytes(),
    );
    assert_eq!(p.online_cpus(), Ok((0..8).collect()));
    put(&r, "sys/devices/system/cpu/online", b"0-3,6");
    assert_eq!(p.online_cpus(), Ok(vec![0, 1, 2, 3, 6]));
    for bad in ["", "\n", "0-7\n\n", "7-0\n", "0-7 \n", "x\n", "0-1024\n"] {
        put(&r, "sys/devices/system/cpu/online", bad.as_bytes());
        assert_eq!(p.online_cpus(), Err(ProbeError::Unreadable), "{bad:?}");
    }
    let _ = std::fs::remove_dir_all(r);
}

/// PRESERVE: the shipped default resolves to an unbudgeted preset whose fit is not evaluated, and it reads no node
/// fact (the node root here has neither MemTotal nor the online list).
#[test]
fn ct_dep_26_the_shipped_default_is_unbudgeted_and_needs_no_node_fact() {
    let share = repo().join("packaging/core/share");
    let selected = PresetRef {
        name: "empty-core".into(),
        revision: NonZeroU32::new(2).unwrap(),
    };
    let resolved = resolve(&share, &selected).unwrap_or_else(|e| panic!("exit 78: {e}"));
    let empty = temp("no-facts");
    let got = fit(
        &resolved.preset,
        &PlatformProber::uninjected_for_test(&empty),
        &hosted(),
    );
    assert!(matches!(got, Ok(FitOutcome::Unbudgeted)), "{got:?}");
    let _ = std::fs::remove_dir_all(empty);
}

/// ALLOW: the 8-core fixture fits fsp01's captured facts.
#[test]
fn ct_dep_26_a_fitting_preset_passes_on_fsp01_facts() {
    let node = node_root("fits", Some(&captured_online()));
    let got = preflight_fit(&fixture("fit-bf3-8c@1"), &node);
    assert!(matches!(got, Ok(FitOutcome::Fits(_))), "{got:?}");
    let _ = std::fs::remove_dir_all(node);
}

/// DENY: an unfit preset is exit 78 with `DEP_PRESET_UNFIT`, and the message names the rule: the §3.8 starting
/// table on fsp01's 8 online CPUs (rule 3, naming the offline CPUs), and an agent budget under its floor (rule 6).
#[test]
fn ct_dep_26_an_unfit_preset_stops_the_start_with_78_and_dep_preset_unfit() {
    let node = node_root("unfit", Some(&captured_online()));
    let mut low_agent = fixture("fit-bf3-8c@1");
    let a = &mut low_agent["slices"][0]["units"][0];
    assert_eq!(a["unit"], "nv-stx-agent.service", "harness: fixture layout");
    a["memory_high_bytes"] = json!(32u64 << 20);
    a["memory_max_bytes"] = json!(64u64 << 20);
    for (preset, names) in [
        (
            fixture("starting-table-16c@1"),
            ["rule 3 (cpu)", "allowed_cpus 8-10"],
        ),
        (
            low_agent,
            ["rule 6 (floors)", "nv-stx-agent.service memory_max_bytes"],
        ),
    ] {
        let e = preflight_fit(&preset, &node).unwrap_err();
        assert!(matches!(e, StartupError::Unfit(_)), "{e:?}");
        assert_eq!(e.exit_code(), EX_CONFIG, "{e}");
        assert_eq!(e.code(), Some(nv_stx_errors::dep::DEP_PRESET_UNFIT), "{e}");
        let text = e.to_string();
        for n in names {
            assert!(text.contains(n), "{n:?} not in: {text}");
        }
    }
    let _ = std::fs::remove_dir_all(node);
}

/// The fit step on a preset the core ships, selected by `node.toml` `resources.preset` and read from the shipped
/// share directory itself (`packaging/core/share`, presets and BOMs as packed).
fn shipped_fit(name: &str, revision: u32, node: &Path) -> Result<FitOutcome, StartupError> {
    let selected = PresetRef {
        name: name.into(),
        revision: NonZeroU32::new(revision).unwrap(),
    };
    let resolved = resolve(&repo().join("packaging/core/share"), &selected)
        .unwrap_or_else(|e| panic!("exit 78: {e}"));
    fit(
        &resolved.preset,
        &PlatformProber::uninjected_for_test(node),
        &hosted(),
    )
}

/// ALLOW: the shipped `dev-combined-bf3-b3220@2`, selected as an operator would, resolves through its r3 BOM and
/// fits fsp01's captured facts (8 online CPUs, the r3 RAM).
#[test]
fn ct_dep_26_the_shipped_8_core_preset_passes_on_fsp01_facts() {
    let node = node_root("shipped-fits", Some(&captured_online()));
    let got = shipped_fit("dev-combined-bf3-b3220", 2, &node);
    assert!(matches!(got, Ok(FitOutcome::Fits(_))), "{got:?}");
    let _ = std::fs::remove_dir_all(node);
}

/// DENY: the same shipped preset on a node with CPUs 0-5 online stops the start with 78 and `DEP_PRESET_UNFIT`,
/// naming rule 3 and nv-stx-lb's offline CPUs.
#[test]
fn ct_dep_26_the_shipped_8_core_preset_stops_the_start_on_six_cpus() {
    let node = node_root("shipped-six", Some("0-5"));
    let e = shipped_fit("dev-combined-bf3-b3220", 2, &node).unwrap_err();
    assert!(matches!(e, StartupError::Unfit(_)), "{e:?}");
    assert_eq!(e.exit_code(), EX_CONFIG, "{e}");
    assert_eq!(e.code(), Some(nv_stx_errors::dep::DEP_PRESET_UNFIT), "{e}");
    let text = e.to_string();
    for n in ["rule 3 (cpu)", "nv-stx-lb.service allowed_cpus 6-7"] {
        assert!(text.contains(n), "{n:?} not in: {text}");
    }
    let _ = std::fs::remove_dir_all(node);
}

/// DENY: a budgeted preset whose node facts are unknowable is exit 78 naming each missing fact (never a default).
#[test]
fn ct_dep_26_a_budgeted_preset_without_node_facts_is_78() {
    let preset = fixture("fit-bf3-8c@1");
    let empty = temp("budgeted-no-facts");
    let e = preflight_fit(&preset, &empty).unwrap_err();
    assert_eq!(e.exit_code(), EX_CONFIG, "{e}");
    match &e {
        StartupError::Facts(m) => assert_eq!(
            m.facts,
            [
                (FACT_MEM_TOTAL, ProbeError::Absent),
                (FACT_ONLINE_CPUS, ProbeError::Absent)
            ]
        ),
        other => panic!("not Facts: {other:?}"),
    }
    // MemTotal alone is not enough
    let ram_only = node_root("ram-only", None);
    match preflight_fit(&preset, &ram_only).unwrap_err() {
        StartupError::Facts(m) => assert_eq!(m.facts, [(FACT_ONLINE_CPUS, ProbeError::Absent)]),
        other => panic!("not Facts: {other:?}"),
    }
    let _ = std::fs::remove_dir_all(empty);
    let _ = std::fs::remove_dir_all(ram_only);
}
