//! The committed EX-D0-02 card-run plans (`tests/benchmarks/dev0/runs/ex-d0-02/`, written by its `gen.py`): each
//! validates off card, each card-guard definition validates, each would pass the card target's checks once the window
//! adds provenance, the window values are placeholders, and every step and output marker a plan relies on exists in
//! `ex02-card.sh`. This is not a card run and is never evidence of one.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_testkit::guard::{OnThrottle, validate_definition};
use nv_stx_testkit::runner::{
    AssertionSpec, BinaryDigest, BuildProvenance, HealthSpec, RunPlan, Target, validate_plan,
};
use std::path::PathBuf;

const STEPS: [&str; 8] = [
    "inventory",
    "install",
    "dormant",
    "stage-preset",
    "enable",
    "enabled-empty",
    "disable",
    "restore",
];

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../benchmarks/dev0/runs/ex-d0-02")
}

fn plans() -> Vec<(String, RunPlan)> {
    let mut v: Vec<(String, RunPlan)> = std::fs::read_dir(dir())
        .unwrap_or_else(|e| panic!("{}: {e}", dir().display()))
        .map(|e| e.unwrap().path())
        .filter(|p| p.to_string_lossy().ends_with(".plan.json"))
        .map(|p| {
            let t = std::fs::read_to_string(&p).unwrap();
            let plan: RunPlan =
                serde_json::from_str(&t).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
            (p.file_name().unwrap().to_string_lossy().into_owned(), plan)
        })
        .collect();
    v.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(
        v.len(),
        STEPS.len(),
        "plan set changed or missing (gen.py --check)"
    );
    v
}

#[test]
fn ex_d0_02_plans_validate_off_card_and_for_the_card_once_provenance_is_added() {
    for (name, p) in plans() {
        validate_plan(&p, Target::OffCardDryRun).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        validate_definition(&p.guard).unwrap_or_else(|e| panic!("{name}: guard {e:?}"));
        assert!(
            p.provenance.is_none(),
            "{name}: provenance is added at the window"
        );
        let e = validate_plan(&p, Target::Card).unwrap_err();
        assert!(e.iter().any(|m| m.contains("provenance")), "{name}: {e:?}");
        let mut ready = p.clone();
        ready.provenance = Some(BuildProvenance {
            status: "interim-pre-0.5".into(),
            builder_host: "aarch64-builder".into(),
            rustc_v: "rustc 1.98.1".into(),
            git_sha: p.source_revision.clone(),
            binaries: p
                .artifacts
                .iter()
                .map(|a| BinaryDigest {
                    name: a.name.clone(),
                    sha256: "0".repeat(64),
                })
                .collect(),
        });
        validate_plan(&ready, Target::Card).unwrap_or_else(|e| panic!("{name}: card {e:?}"));
        assert_eq!(p.guard.on_throttle, OnThrottle::Label, "{name}");
        assert!(
            !p.guard.uses_data_disk,
            "{name}: EX-D0-02 never touches the data disk"
        );
    }
}

#[test]
fn ex_d0_02_steps_run_in_order_and_window_values_are_placeholders() {
    for (i, (name, p)) in plans().into_iter().enumerate() {
        let w = &p.guard.workload;
        assert_eq!(w[1], STEPS[i], "{name}: step order");
        match w[1].as_str() {
            "install" => assert_eq!(w[2], "SOURCE-REVISION-AT-WINDOW", "{name}"),
            "dormant" => {
                assert_eq!(
                    w[2], p.run_id,
                    "{name}: the script names its units from this"
                );
                assert_eq!(
                    w[3..],
                    ["DEST-HOST-AT-WINDOW", "DEST-PORT-AT-WINDOW"],
                    "{name}"
                );
                let own = [
                    format!("run-{}-pc.service", p.run_id),
                    format!("run-{}-nc.service", p.run_id),
                ];
                assert_eq!(p.guard.created_units, own, "{name}");
                assert_eq!(p.guard.stop_units, own, "{name}");
                assert_eq!(p.guard.ip_accounting_units, ["nvstx.slice"], "{name}");
            }
            "stage-preset" => assert!(
                p.artifacts.iter().any(|a| a.name == "bom-r2.json"),
                "{name}: ships the r2 BOM"
            ),
            "enabled-empty" => assert_eq!(w[2], "1800", "{name}: 30 minutes"),
            // the restore deletes accounts and trees: never runnable without the operator's go
            "restore" => assert_eq!(w[2..], ["--go", "GO-AT-WINDOW"], "{name}"),
            _ => assert_eq!(w.len(), 2, "{name}"),
        }
        assert!(p.ct_ids.is_empty(), "{name}: claims no CT");
    }
}

#[test]
fn ex_d0_02_plans_name_steps_and_markers_the_script_prints() {
    let s = std::fs::read_to_string(dir().join("ex02-card.sh")).unwrap();
    assert!(
        s.contains("say \"RESULT PASS"),
        "the script's result line changed"
    );
    assert!(
        s.contains("say() { printf 'EX02 %s %s\\n'"),
        "the script's prefix changed"
    );
    assert!(
        s.contains("printf 'EX02 HARNESS UNHEALTHY %s\\n'"),
        "the unhealthy marker changed"
    );
    for (name, p) in plans() {
        let w = &p.guard.workload;
        assert_eq!(w[0], "./ex02-card.sh", "{name}");
        let step = &w[1];
        assert!(
            s.contains(&format!("\n{step})")),
            "{name}: no `{step})` case in ex02-card.sh"
        );
        for a in &p.assertions {
            match a {
                AssertionSpec::StdoutContains { text, .. } => {
                    assert_eq!(text, &format!("EX02 {step} RESULT PASS"), "{name}");
                }
                AssertionSpec::ExitCode { equals, .. } => assert_eq!(*equals, 0, "{name}"),
                AssertionSpec::Refused { .. } => panic!("{name}: no refused assertion here"),
            }
        }
        for h in &p.workload_health {
            let HealthSpec::StdoutLacks { text, .. } = h;
            assert_eq!(text, "EX02 HARNESS UNHEALTHY", "{name}");
        }
    }
}

/// gen.py's card-ready mode, end to end with stand-in artifacts: it finds the committed r2 BOM from its own directory
/// (it looked under `tests/` until 7 November 2026, so every window run would have stopped with FileNotFoundError),
/// writes the eight plans with the window values, and binds the BOM by the committed file's digest. A record naming
/// another revision is still refused.
#[test]
fn ex_d0_02_gen_writes_card_ready_plans_bound_to_the_committed_bom() {
    let hex = nv_stx_testkit::runner::sha256_hex;
    let tmp = std::env::temp_dir().join(format!("ex02-gen-{}", std::process::id()));
    let (cg, core, out) = (tmp.join("cg"), tmp.join("core"), tmp.join("out"));
    std::fs::create_dir_all(&cg).unwrap();
    std::fs::create_dir_all(&core).unwrap();
    let rev = "0123456789abcdef0123456789abcdef01234567";
    std::fs::write(cg.join("card-guard"), b"stand-in card-guard").unwrap();
    std::fs::write(core.join("nv-stx-core_0.1.0_arm64.deb"), b"stand-in deb").unwrap();
    let cg_rec = serde_json::json!({"artifact": "card-guard", "target": "aarch64-unknown-linux-gnu",
        "source": {"dirty": false, "revision": rev}, "binary": {"sha256": hex(b"stand-in card-guard")},
        "toolchain": {"rustc": "rustc 1.98.1 (stand-in)"}});
    std::fs::write(cg.join("build-record.v1.json"), cg_rec.to_string()).unwrap();
    let core_rec = |r: &str| {
        serde_json::json!({"source_revision": r,
            "deb": {"file": "nv-stx-core_0.1.0_arm64.deb", "sha256": hex(b"stand-in deb")}})
        .to_string()
    };
    let run_gen = |args: &[&str]| {
        std::process::Command::new("python3")
            .args(["-I", "-B"])
            .arg(dir().join("gen.py"))
            .args(args)
            .output()
            .unwrap()
    };
    let (cg_s, core_s, out_s) = (
        cg.to_string_lossy().into_owned(),
        core.to_string_lossy().into_owned(),
        out.to_string_lossy().into_owned(),
    );
    let argv = [
        "--card-guard-dir",
        &cg_s,
        "--core-dir",
        &core_s,
        "--source-revision",
        rev,
        "--builder-host",
        "aarch64-builder",
        "--dest-host",
        "192.0.2.1",
        "--dest-port",
        "22",
        "--restore-go",
        "operator-standing-order-20261106-1701",
        "--out",
        &out_s,
    ];
    std::fs::write(core.join("package-core.json"), core_rec(rev)).unwrap();
    let o = run_gen(&argv);
    assert!(
        o.status.success(),
        "gen.py card-ready failed: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    let bom = std::fs::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../evidence/bom/bf3-b3220-fsp01-dev-r2/bom.json.raw"),
    )
    .unwrap();
    let mut n = 0;
    for e in std::fs::read_dir(&out).unwrap() {
        let p = e.unwrap().path();
        let plan: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
        n += 1;
        assert_eq!(plan["source_revision"], rev, "{}", p.display());
        let w = plan["guard"]["workload"].to_string();
        assert!(
            !w.contains("-AT-WINDOW"),
            "{}: a placeholder is left: {w}",
            p.display()
        );
        for b in plan["provenance"]["binaries"].as_array().unwrap() {
            if b["name"] == "bom-r2.json" {
                assert_eq!(b["sha256"], hex(&bom), "{}", p.display());
            }
        }
    }
    assert_eq!(n, STEPS.len(), "one card-ready plan per step");
    // DENY: the .deb's record names another revision
    std::fs::write(
        core.join("package-core.json"),
        core_rec("f".repeat(40).as_str()),
    )
    .unwrap();
    let o = run_gen(&argv);
    assert!(
        !o.status.success()
            && String::from_utf8_lossy(&o.stderr)
                .contains("the .deb's revision is not --source-revision"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    std::fs::remove_dir_all(&tmp).unwrap();
}
