//! CT-DEP-11, -12, -39/-48 (golden parts), -60, -61, -62: the Rust verifier reproduces every verdict of the
//! independent reference `tools/fixture-ref/nvx.py` on `schemas/formats/fixtures/artifact/` (MASTER_PLAN F24), and one
//! flipped byte in each region of every positive changes the outcome.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr
)] // an integration-test file; SEAM-01 §3.11 allows these in tests (the run counts go to stderr)

use nv_stx_package::{
    AdmissionMode, ArtifactDigest, DeploymentProfile, PlatformFacts, TrustPolicy,
    VerificationPolicy, verify_slice,
};

/// Strict artifact-digest text parse (`ArtifactDigest`'s `FromStr`, SEAM-02 §3.7b).
fn digest(s: &str) -> ArtifactDigest {
    s.parse()
        .unwrap_or_else(|e| panic!("non-canonical expected digest {s:?}: {e:?}"))
}
use serde_json::Value;
use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};

const NOW: u64 = 1_793_491_200; // 2026-11-01T00:00:00Z, the reference's default
const CASES: usize = 124; // 3 step-5 DT_VERNEED goldens (WP-D0-02, 7 Nov 2026); 3 WP-D0-02 task 5 negatives (unknown-signer, wrong-key-under-listed-id, too-many-files); 1 production-signed generic-x86-64 golden (S1.7 bed proof, 7 Nov 2026); 4 step-5 version-fact goldens in SEAM-19 0.32; 10 V8 goldens in 0.19 (SEAM-16 0.11 §3.6.1); 9 extension goldens in 0.18
const POLICIES: usize = 3;
/// The Rust codes allowed where the reference says `REFERENCE_UNSUPPORTED` (an explicit set, agreed with nv-stx3 and
/// nv-stx4): at step 8 a plugin/provider artifact that passes V10 and V12 must be refused for the checks this
/// verifier does not implement yet. When V8, V9 or V11 land, this set and the fixtures change together.
const REFERENCE_UNSUPPORTED_ALLOWED: [&str; 1] = ["EXT_CHECKS_NOT_IMPLEMENTED"];

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schemas/formats/fixtures/artifact")
}

fn json(p: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap()
}

/// The platform file a run names (`"platform"`, SEAM-19 0.16 CT-DEP-71), else the card fixture.
fn platform_file(r: &Value) -> &str {
    r.get("platform")
        .and_then(Value::as_str)
        .unwrap_or("platform-fixture.json")
}

fn platform(d: &Path, file: &str) -> PlatformFacts {
    let v = json(&d.join(file));
    let opt = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_owned);
    let deployment_profile = match v["deployment_profile"].as_str().unwrap() {
        "bluefield" => DeploymentProfile::Bluefield,
        "generic-host" => DeploymentProfile::GenericHost,
        other => panic!("{file}: unknown deployment_profile {other:?}"),
    };
    let strs = |k: &str| {
        v[k].as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    let s = |k: &str| v[k].as_str().unwrap().to_owned();
    PlatformFacts {
        deployment_profile,
        host_class: opt("host_class"),
        triple: s("triple"),
        cpu_features: strs("cpu_features"),
        glibc: s("glibc"),
        kernel: s("kernel"),
        os: s("os"),
        // a generic host has no BSP and no card (SEAM-19 0.16 §3.28.2)
        bsp: opt("bsp").unwrap_or_default(),
        doca: opt("doca"),
        card: opt("card").unwrap_or_default(),
        installed_abis: v["installed_abis"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, vs)| {
                (
                    k.clone(),
                    vs.as_array()
                        .unwrap()
                        .iter()
                        .map(|x| x.as_str().unwrap().to_owned())
                        .collect(),
                )
            })
            .collect::<BTreeMap<_, _>>(),
        installed_dependencies: strs("installed_dependencies")
            .iter()
            .map(|d| digest(d))
            .collect(),
    }
}

struct Outcome {
    expect: String,
    step: Option<u8>,
    signature_status: Option<&'static str>,
    provenance_status: Option<&'static str>,
    digest: Option<String>,
    detail: String,
}

fn run(blob: &[u8], r: &Value, d: &Path, pf: &PlatformFacts, budget: u64) -> Outcome {
    let policy = r
        .get("policy")
        .and_then(Value::as_str)
        .map(|p| TrustPolicy::from_json(&std::fs::read(d.join(p)).unwrap()).unwrap());
    let mode = match r["mode"].as_str().unwrap() {
        "production" => AdmissionMode::Production,
        _ => AdmissionMode::Development {
            epoch: NonZeroU64::new(2).unwrap(),
        },
    };
    let vp = VerificationPolicy {
        mode,
        trust: policy.as_ref(),
        platform: pf,
        staging_budget_bytes: budget,
        expected_digest: r.get("expected_digest").and_then(Value::as_str).map(digest),
        now_unix_s: Some(r.get("now").and_then(Value::as_u64).unwrap_or(NOW)),
    };
    match verify_slice(blob, &vp) {
        Ok(v) => Outcome {
            expect: "ok".into(),
            step: None,
            signature_status: Some(v.signature_status.as_str()),
            provenance_status: Some(v.provenance_status.as_str()),
            digest: Some(v.artifact_digest_text()),
            detail: String::new(),
        },
        Err(e) => {
            let r = e
                .rejection()
                .unwrap_or_else(|| panic!("expected a verdict, got a stream or sink error: {e}"));
            Outcome {
                expect: r.code.as_str().into(),
                step: Some(r.step()),
                signature_status: None,
                provenance_status: None,
                digest: None,
                detail: r.detail.clone(),
            }
        }
    }
}

/// The reference's regions: the first header's checksum, the first entry-padding byte (after the 6-byte `nvx-layout`
/// data; SEAM-19 INV-DEP-53, CT-DEP-63), a manifest byte, the first listed file's last byte, and the middle of every
/// signature entry.
fn flip_points(blob: &[u8]) -> Vec<(&'static str, usize)> {
    let mut pts = vec![("tar header checksum", 148), ("entry padding", 512 + 6)];
    let (mut off, mut idx) = (0usize, 0usize);
    while off + 512 <= blob.len() && blob[off..off + 512].iter().any(|&c| c != 0) {
        let h = &blob[off..off + 512];
        let size_txt = std::str::from_utf8(&h[124..136])
            .unwrap()
            .trim_matches(|c| c == '\0' || c == ' ');
        let size = usize::from_str_radix(size_txt, 8).unwrap_or(0);
        let name = std::str::from_utf8(h[..100].split(|&c| c == 0).next().unwrap()).unwrap();
        let data = off + 512;
        if name == "manifest.json" {
            pts.push(("manifest", data + size / 2));
        } else if idx == 2 && size > 0 {
            pts.push(("file payload", data + size - 1));
        } else if name.starts_with("signatures/") && size > 0 {
            pts.push(("signature", data + size / 2));
        }
        off = data + size.div_ceil(512) * 512;
        idx += 1;
    }
    pts
}

#[test]
fn ct_dep_11_rust_verifier_agrees_with_the_reference() {
    let d = dir();
    let mut names: Vec<String> = std::fs::read_dir(&d)
        .unwrap()
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| n.ends_with(".expect.json") && n != "policies.expect.json")
        .map(|n| n.trim_end_matches(".expect.json").to_owned())
        .collect();
    names.sort();
    assert_eq!(
        names.len(),
        CASES,
        "fixture set changed: regenerate with tools/fixture-ref/nvx.py and update CASES"
    );
    let (mut runs, mut flips, mut failures) = (0usize, 0usize, Vec::new());
    for name in &names {
        let blob = std::fs::read(d.join(format!("{name}.nvx"))).unwrap();
        let meta = json(&d.join(format!("{name}.expect.json")));
        // The SEAM-19 §3.14 fixtures: every expect file carries the SEAM-19 version of the tree, a derived region the
        // stamp PR moves with the catalogue (SEAM-01 INV-WS-63). This crate's SEAM_VERSION is derived the same way,
        // so a difference is a hand edit or a missed stamp, never a missed regeneration
        if meta["seam"] != "SEAM-19" || meta["seam_version"] != nv_stx_package::SEAM_VERSION {
            failures.push(format!(
                "{name}: seam {} version {}, want SEAM-19 {:?}; a hand edit or a missed stamp (cargo xtask seam-stamp)",
                meta["seam"],
                meta["seam_version"],
                nv_stx_package::SEAM_VERSION
            ));
        }
        for r in meta["runs"].as_array().unwrap() {
            runs += 1;
            let pf_file = platform_file(r);
            let pf = platform(&d, pf_file);
            let budget = json(&d.join(pf_file))["staging_budget_bytes"]
                .as_u64()
                .unwrap();
            let got = run(&blob, r, &d, &pf, budget);
            let want = r["expect"].as_str().unwrap();
            let ctx = format!(
                "{name} [{} / {} / {pf_file}]",
                r["mode"],
                r.get("policy").and_then(Value::as_str).unwrap_or("-")
            );
            let code_ok = if want == "REFERENCE_UNSUPPORTED" {
                REFERENCE_UNSUPPORTED_ALLOWED.contains(&got.expect.as_str())
            } else {
                got.expect == want
            };
            if !code_ok {
                failures.push(format!("{ctx}: got {}, want {want}", got.expect));
                continue;
            }
            // the subcode (SEAM-16 §3.6) tells V10 (`manifest_inconsistent`) from V12 (`error_declaration_invalid`);
            // every EXT_PACKAGE_REJECTED run must name one, so the field cannot silently go missing
            if want == "EXT_PACKAGE_REJECTED" {
                match r.get("subcode").and_then(Value::as_str) {
                    None => failures.push(format!(
                        "{ctx}: an EXT_PACKAGE_REJECTED run without a subcode"
                    )),
                    Some(s) if !got.detail.starts_with(&format!("{s}:")) => {
                        failures.push(format!("{ctx}: detail {:?}, want subcode {s}", got.detail));
                    }
                    Some(_) => {}
                }
            }
            if let Some(step) = r.get("step").and_then(Value::as_u64)
                && got.step.map(u64::from) != Some(step)
            {
                failures.push(format!("{ctx}: step {:?}, want {step}", got.step));
            }
            for (k, g) in [
                ("signature_status", got.signature_status),
                ("provenance_status", got.provenance_status),
            ] {
                if let Some(w) = r.get(k).and_then(Value::as_str)
                    && g != Some(w)
                {
                    failures.push(format!("{ctx}: {k} {g:?}, want {w}"));
                }
            }
            if want == "ok" {
                if let Some(w) = r.get("expected_digest").and_then(Value::as_str)
                    && got.digest.as_deref() != Some(w)
                {
                    failures.push(format!("{ctx}: digest {:?}", got.digest));
                }
                for (label, off) in flip_points(&blob) {
                    if label == "signature" && r.get("policy").is_none() {
                        continue; // signatures carry no evidence without a trust policy (reference rule)
                    }
                    let mut m = blob.clone();
                    m[off] ^= 1;
                    flips += 1;
                    let o = run(&m, r, &d, &pf, budget);
                    if o.expect == "ok"
                        && o.signature_status == got.signature_status
                        && o.provenance_status == got.provenance_status
                    {
                        failures.push(format!(
                            "{ctx}: flipping the {label} byte {off} changed nothing"
                        ));
                    }
                }
            }
        }
    }
    eprintln!("ct_dep_11: {CASES} cases, {runs} runs, {flips} byte flips");
    assert!(runs >= CASES && flips > 0);
    assert!(
        failures.is_empty(),
        "{} disagreements:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn ct_dep_61_policy_loads_match_the_reference() {
    let d = dir();
    let exp = json(&d.join("policies.expect.json"));
    let map = exp["policies"].as_object().unwrap();
    assert_eq!(map.len(), POLICIES);
    for (name, want) in map {
        let got = match TrustPolicy::from_json(&std::fs::read(d.join(name)).unwrap()) {
            Ok(p) => {
                assert_eq!(
                    p.acceptable_on_card(),
                    p.policy_class != nv_stx_package::PolicyClass::Fixture
                );
                "ok"
            }
            Err(_) => "policy_invalid",
        };
        assert_eq!(got, want.as_str().unwrap(), "{name}");
    }
}
