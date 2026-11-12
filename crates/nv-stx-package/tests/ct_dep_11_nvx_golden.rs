//! CT-DEP-11, -12, -39/-48 (golden parts), -60, -61, -62: the Rust verifier reproduces every verdict of the
//! independent reference `tools/fixture-ref/nvx.py` on `schemas/formats/fixtures/artifact/` (MASTER_PLAN F24), and one
//! flipped byte in each region of every positive changes the outcome.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr
)] // an integration-test file; SEAM-01 §3.11 allows these in tests (the run counts go to stderr)

use nv_stx_package::extension::manifest::ExtensionClass;
use nv_stx_package::{
    AbiBasis, AdmissionMode, ArtifactDigest, CeilingSet, Ceilings, DeploymentProfile,
    InstallAuthority, PlatformFacts, TrustPolicy, VerificationPolicy, WorkerMaxima, verify_slice,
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
const CASES: usize = 179; // 8 step-7 vendor-linked dependency goldens in reference v15 (the XO's ruling of 12 Nov 2026: rule (c) through the dependencies, transitively); 15 SEAM-19 §3.28.2 step-7 vendor-pins goldens in reference v15 (PR/dep-step7-vendor-pins); 9 extension.metrics goldens in reference v14 (WP-D2-02 slice 7); 4 V9 exact-number goldens in reference v13 (PR/mgt-19-exact-wiring, SEAM-17 §3.16.4); 2 step-7 dependency goldens in the parallel reference v13 (dependency-supplied-plugin and -profile, PR/agent-supplied-deps); operator ruling q78: the 2 debug-tool goldens replaced by 1 retired-kind golden; 1 ABI-basis golden in reference v12 (plugin-worker-rpc, ruling R2); 17 V9/V10-authority/V11 goldens in reference v11 (PR/plugin-pack-checks); 3 step-5 DT_VERNEED goldens (WP-D0-02, 7 Nov 2026); 3 WP-D0-02 task 5 negatives (unknown-signer, wrong-key-under-listed-id, too-many-files); 1 production-signed generic-x86-64 golden (S1.7 bed proof, 7 Nov 2026); 4 step-5 version-fact goldens in SEAM-19 0.32; 10 V8 goldens in 0.19 (SEAM-16 0.11 §3.6.1); 9 extension goldens in 0.18
const POLICIES: usize = 3;
/// The ceilings file a run names by default (reference v11): the interim node ceilings.
const DEFAULT_CEILINGS: &str = "ceilings-node.json";

/// A ceilings set from the reference's JSON shape (`{capabilities: {class: [names]}, worker: {...}}`).
fn ceiling_set(v: &Value) -> CeilingSet {
    let capabilities = v["capabilities"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(class, names)| {
            let class: ExtensionClass = serde_json::from_value(Value::String(class.clone()))
                .unwrap_or_else(|e| panic!("ceilings: class {class}: {e}"));
            let names = names
                .as_array()
                .unwrap()
                .iter()
                .map(|n| n.as_str().unwrap().to_owned())
                .collect();
            (class, names)
        })
        .collect();
    let w = |k: &str| v["worker"][k].as_u64().unwrap();
    CeilingSet {
        capabilities,
        worker: WorkerMaxima {
            memory_bytes: w("memory_bytes"),
            cpu_milli: w("cpu_milli"),
            pids: w("pids"),
            fds: w("fds"),
            scratch_bytes: w("scratch_bytes"),
            output_ratio: w("output_ratio"),
        },
    }
}

/// A run's ceilings (`"ceilings"`, default [`DEFAULT_CEILINGS`]; `"none"` passes none).
fn ceilings(d: &Path, r: &Value) -> Option<Ceilings> {
    let file = r
        .get("ceilings")
        .and_then(Value::as_str)
        .unwrap_or(DEFAULT_CEILINGS);
    if file == "none" {
        return None;
    }
    let v = json(&d.join(file));
    Some(Ceilings {
        node: ceiling_set(&v["node"]),
        tenant: v.get("tenant").map(ceiling_set),
        system_qualified_native: v["system_qualified_native"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap().to_owned())
            .collect(),
    })
}

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schemas/formats/fixtures/artifact")
}

fn json(p: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap()
}

/// The platform release's host ABIs (reference v12, ruling R2): the inventory of a run naming
/// `"abi_basis": "platform_release"`.
fn release_abis(d: &Path) -> BTreeMap<String, Vec<String>> {
    serde_json::from_value(json(&d.join("abis-platform-release.json"))).unwrap()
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
        // reference v15: optional, absent is none (the agent's set of vendor-linked or unknown dependencies)
        vendor_linked_dependencies: v
            .get("vendor_linked_dependencies")
            .map(|_| {
                strs("vendor_linked_dependencies")
                    .iter()
                    .map(|d| digest(d))
                    .collect()
            })
            .unwrap_or_default(),
    }
}

struct Outcome {
    expect: String,
    step: Option<u8>,
    signature_status: Option<&'static str>,
    provenance_status: Option<&'static str>,
    digest: Option<String>,
    /// Reference v15: an accepted artifact's `vendor_linked` (SEAM-19 §3.28.2 step 7).
    vendor_linked: Option<bool>,
    detail: String,
}

fn run(blob: &[u8], r: &Value, d: &Path, pf: &PlatformFacts, budget: u64) -> Outcome {
    let policy = r
        .get("policy")
        .and_then(Value::as_str)
        .map(|p| TrustPolicy::from_json(&std::fs::read(d.join(p)).unwrap()).unwrap());
    run_with(blob, r, d, pf, budget, policy)
}

/// [`run`] with the trust policy given instead of the run's `policy` file.
fn run_with(
    blob: &[u8],
    r: &Value,
    d: &Path,
    pf: &PlatformFacts,
    budget: u64,
    policy: Option<TrustPolicy>,
) -> Outcome {
    let mode = match r["mode"].as_str().unwrap() {
        "production" => AdmissionMode::Production,
        _ => AdmissionMode::Development {
            epoch: NonZeroU64::new(2).unwrap(),
        },
    };
    let install_authority = match r.get("authority").and_then(Value::as_str) {
        None | Some("node") => InstallAuthority::Node,
        Some("tenant") => InstallAuthority::Tenant,
        Some(other) => panic!("unknown authority {other:?}"),
    };
    let ceilings = ceilings(d, r);
    // reference v12: the run's ABI basis, the installed host's (the platform file's installed_abis) unless it names the
    // platform release's
    let release = release_abis(d);
    let abi_basis = match r.get("abi_basis").and_then(Value::as_str) {
        None | Some("installed_host") => AbiBasis::InstalledHost,
        Some("platform_release") => AbiBasis::PlatformRelease(&release),
        Some(other) => panic!("unknown abi_basis {other:?}"),
    };
    let vp = VerificationPolicy {
        mode,
        trust: policy.as_ref(),
        platform: pf,
        abi_basis,
        staging_budget_bytes: budget,
        expected_digest: r.get("expected_digest").and_then(Value::as_str).map(digest),
        now_unix_s: Some(r.get("now").and_then(Value::as_u64).unwrap_or(NOW)),
        install_authority,
        ceilings: ceilings.as_ref(),
    };
    match verify_slice(blob, &vp) {
        Ok(v) => Outcome {
            expect: "ok".into(),
            step: None,
            signature_status: Some(v.signature_status.as_str()),
            provenance_status: Some(v.provenance_status.as_str()),
            digest: Some(v.artifact_digest_text()),
            vendor_linked: Some(v.vendor_linked),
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
                vendor_linked: None,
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
            let ctx = format!(
                "{ctx} [{} / {}]",
                r.get("authority").and_then(Value::as_str).unwrap_or("node"),
                r.get("ceilings")
                    .and_then(Value::as_str)
                    .unwrap_or(DEFAULT_CEILINGS)
            );
            // reference v11 implements every step-8 check, so every run names an exact code (no REFERENCE_UNSUPPORTED)
            if got.expect != want {
                failures.push(format!("{ctx}: got {}, want {want}", got.expect));
                continue;
            }
            // the subcode (SEAM-16 §3.6) tells V8, V9, V10's halves, V11 and V12 apart; every EXT_PACKAGE_REJECTED run
            // must name one, so the field cannot silently go missing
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
            // reference v15: a run that names vendor_linked holds the accepted outcome's value to it
            if let Some(w) = r.get("vendor_linked").and_then(Value::as_bool)
                && got.vendor_linked != Some(w)
            {
                failures.push(format!(
                    "{ctx}: vendor_linked {:?}, want {w}",
                    got.vendor_linked
                ));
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
fn the_interim_node_ceilings_match_the_reference() {
    // two implementations of OD-EXT-34 (a): the reference builds its file from the registry JSON and the §3.30 text,
    // the verifier from its own registry parse and SANDBOX_MAXIMA; a drift in either fails here
    let d = dir();
    let reference = ceilings(&d, &serde_json::json!({})).unwrap();
    assert_eq!(Ceilings::interim_node().unwrap(), reference);
    // and the tenant file only adds a tenant ceiling equal to the node's
    let tenant = ceilings(&d, &serde_json::json!({"ceilings": "ceilings-tenant.json"})).unwrap();
    assert_eq!(tenant.tenant.as_ref(), Some(&reference.node));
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

/// A policy written before `debug-tool` was retired: `debug-tool` added to every publisher's `allowed_kinds` and
/// `allowed_classes`, plus one publisher that allowed nothing else.
fn with_retired_debug_tool(bytes: &[u8]) -> Vec<u8> {
    let mut v: Value = serde_json::from_slice(bytes).unwrap();
    let pubs = v["publishers"].as_array_mut().unwrap();
    for p in pubs.iter_mut() {
        p["allowed_kinds"]
            .as_array_mut()
            .unwrap()
            .push("debug-tool".into());
        p["allowed_classes"]
            .as_array_mut()
            .unwrap()
            .push("debug-tool".into());
    }
    if let Some(first) = pubs.first().cloned() {
        let mut only = first;
        only["publisher_id"] = "q78-retired-only".into();
        only["allowed_kinds"] = serde_json::json!(["debug-tool"]);
        only["allowed_classes"] = serde_json::json!(["debug-tool"]);
        pubs.push(only);
    }
    serde_json::to_vec(&v).unwrap()
}

/// Operator ruling q78 (XO: #1627 review M1 as HIGH). DENY: a policy naming the retired `debug-tool` still loads, the
/// retired entries are skipped and never allowed (a debug-tool package stays refused), and an unknown kind still
/// fails the whole policy. ALLOW: every other golden verdict under that policy equals the verdict under the original,
/// so a card holding an old pre-release policy keeps verifying packages without a reprovision.
#[test]
fn a_policy_naming_the_retired_debug_tool_loads_and_allows_only_the_rest() {
    let d = dir();
    let mut names: Vec<String> = std::fs::read_dir(&d)
        .unwrap()
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| n.ends_with(".expect.json") && n != "policies.expect.json")
        .map(|n| n.trim_end_matches(".expect.json").to_owned())
        .collect();
    names.sort();
    let (mut compared, mut oks, mut retired_refused) = (0usize, 0usize, 0usize);
    for name in &names {
        let blob = std::fs::read(d.join(format!("{name}.nvx"))).unwrap();
        let meta = json(&d.join(format!("{name}.expect.json")));
        for r in meta["runs"].as_array().unwrap() {
            let Some(file) = r.get("policy").and_then(Value::as_str) else {
                continue;
            };
            let bytes = std::fs::read(d.join(file)).unwrap();
            let original = TrustPolicy::from_json(&bytes).unwrap();
            let old = with_retired_debug_tool(&bytes);
            let loaded = TrustPolicy::from_json(&old)
                .unwrap_or_else(|e| panic!("{file} with debug-tool must still load: {e:?}"));
            // the retired entries are gone and the retired-only publisher is dropped: what is allowed is unchanged
            assert_eq!(loaded.publishers, original.publishers, "{file}");
            assert!(original.retired_skipped.is_empty(), "{file}");
            // two entries per publisher, plus the retired-only publisher's two and its drop (none with no publisher)
            let n = original.publishers.len();
            let want_skipped = if n == 0 { 0 } else { 2 * n + 3 };
            assert_eq!(
                loaded.retired_skipped.len(),
                want_skipped,
                "{file}: {:?}",
                loaded.retired_skipped
            );
            assert_eq!(
                loaded
                    .retired_skipped
                    .contains(&"q78-retired-only: dropped".to_owned()),
                n > 0,
                "{file}"
            );
            let pf_file = platform_file(r);
            let pf = platform(&d, pf_file);
            let budget = json(&d.join(pf_file))["staging_budget_bytes"]
                .as_u64()
                .unwrap();
            let want = run_with(&blob, r, &d, &pf, budget, Some(original));
            let got = run_with(&blob, r, &d, &pf, budget, Some(loaded));
            assert_eq!(
                (&got.expect, got.step, &got.digest),
                (&want.expect, want.step, &want.digest),
                "{name} under {file} with debug-tool"
            );
            compared += 1;
            if got.expect == "ok" {
                oks += 1;
            }
            if name == "retired-kind-debug-tool" {
                assert_ne!(got.expect, "ok", "a debug-tool package is never admitted");
                retired_refused += 1;
            }
        }
    }
    assert!(compared > 0 && oks > 0, "compared {compared}, ok {oks}");
    assert_eq!(
        retired_refused, 1,
        "the retired-kind fixture ran under the policy"
    );
    // fail closed is unchanged: an unknown (never valid) kind or class still fails the whole policy
    let bytes = std::fs::read(d.join("policy-fixture.json")).unwrap();
    for field in ["allowed_kinds", "allowed_classes"] {
        let mut v: Value = serde_json::from_slice(&bytes).unwrap();
        v["publishers"][0][field]
            .as_array_mut()
            .unwrap()
            .push("firmware".into());
        assert!(
            TrustPolicy::from_json(&serde_json::to_vec(&v).unwrap()).is_err(),
            "{field}: firmware"
        );
    }
}
