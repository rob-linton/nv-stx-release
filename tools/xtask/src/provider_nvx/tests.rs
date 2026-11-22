//! `package-provider --nvx` tests. The oracle is the real verifier (`nv_stx_package::verify_slice`, SEAM-19 steps
//! 2-14 with SEAM-16 V8-V12 at step 8), never a re-implementation; `tools/fixture-ref/nvx.py` is the second, through
//! `NV_STX_NVX_SAMPLE_OUT` (the evidence manifest runs it).
//!
//! Signing follows `tools/signing/nvx-sign.py` byte for byte: the release statement is derived from the request's
//! manifest bytes, each DSSE envelope is JCS, and the envelopes are appended to the unsigned `.nvx` as
//! `signatures/NNN.dsse.json` before the end blocks. The keys are seeded in memory and listed only in a `fixture`-class
//! copy of `packaging/trust/pre-release.trust-policy.json` that swaps the keys and nothing else (XO ruling 1,
//! 10 November 2026): a `fixture-` key is never trusted under the pre-release policy itself (SEAM-19 INV-DEP-52).

use super::*;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use nv_stx_build::record::BuildRecord;
use nv_stx_package::dsse::{PROVENANCE_TYPE, RELEASE_STATEMENT_TYPE, b64_decode, b64_encode, pae};
use nv_stx_package::json::jcs;
use nv_stx_package::{
    DepCode, PolicyClass, ProvenanceStatus, SignatureStatus, VerifyError, sha256,
};

/// One named mutation of a test input.
pub(crate) type Edit<T> = fn(&mut T);

const REAL_POLICY: &str = "packaging/trust/pre-release.trust-policy.json";
const PLATFORM: &str = "schemas/formats/fixtures/artifact/platform-generic-x86_64-nvme.json";
const CP023: (&str, &str) = ("nv-stx-cp-023-admin", "nv-stx-cp-023-admin");
const CP020: (&str, &str) = (
    "nv-stx-cp-020-rack-telemetry",
    "nv-stx-cp-020-rack-telemetry",
);
const AUTHN: (&str, &str) = ("nv-stx-authn-reference", "nv-stx-authn-reference");
const CP006: (&str, &str) = (
    "nv-stx-cp-006-telemetry-export",
    "nv-stx-cp-006-telemetry-export",
);

pub(crate) fn tree(p: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").join(p)
}

fn real_policy_value() -> Value {
    serde_json::from_slice(&std::fs::read(tree(REAL_POLICY)).unwrap()).unwrap()
}

/// Trusted time inside the committed policy's freshness window.
pub(crate) fn now() -> u64 {
    real_policy_value()["freshness"]["issued_at_s"]
        .as_u64()
        .unwrap()
        + 60
}

/// A minimal ELF64 x86-64 executable header (as `nv-stx-package`'s writer tests use): step 5 reads `e_machine`,
/// step 9 the ELF magic, V8 the (absent) dynamic section.
pub(crate) fn elf_x86_64() -> Vec<u8> {
    let mut h = vec![0u8; 64];
    h[..4].copy_from_slice(b"\x7fELF");
    h[4] = 2;
    h[5] = 1;
    h[6] = 1;
    h[16..18].copy_from_slice(&2u16.to_le_bytes());
    h[18..20].copy_from_slice(&62u16.to_le_bytes());
    h.extend_from_slice(b"package-provider test entrypoint\n");
    h
}

pub(crate) fn inventory(bin: &str, first_party_unsafe: Value, native: Value) -> Vec<u8> {
    serde_json::to_vec(
        &json!({"artifact": bin, "first_party_unsafe": first_party_unsafe,
                               "third_party_native": native, "third_party_vendored": []}),
    )
    .unwrap()
}

/// A clean generic-host x86_64 release record for `(pkg, bin)` from the SEAM-01 golden fixture, bound to its bytes.
pub(crate) fn dist_with(
    pkg_bin: (&str, &str),
    inv: Vec<u8>,
    edit: impl FnOnce(&mut BuildRecord),
) -> ProviderDist {
    let (pkg, bin) = pkg_bin;
    let mut record: BuildRecord = serde_json::from_slice(
        &std::fs::read(tree("schemas/workspace/fixtures/build-record.valid.json")).unwrap(),
    )
    .unwrap();
    let binary = elf_x86_64();
    let sbom = format!("{{\"bomFormat\":\"CycloneDX\",\"bin\":\"{bin}\"}}").into_bytes();
    record.artifact = bin.into();
    record.package = pkg.into();
    record.target = "x86_64-unknown-linux-gnu".into();
    record.deployment_profile = Some("generic-host".into());
    // a subset of the generic x86_64 platform fixture's features
    record.cpu_baseline = "aes,sse4.2".into();
    record.binary.sha256 = sha256_hex(&binary);
    record.binary.size_bytes = binary.len() as u64;
    record.binary.elf_machine = "x86-64".into();
    record.sbom.sha256 = sha256_hex(&sbom);
    record.unsafe_inventory.sha256 = sha256_hex(&inv);
    edit(&mut record);
    let record_bytes = serde_json::to_vec(&record).unwrap();
    ProviderDist {
        dist: DistOutput {
            record,
            binary,
            sbom,
            record_bytes,
        },
        inventory: inv,
    }
}

fn dist(pkg_bin: (&str, &str)) -> ProviderDist {
    dist_with(pkg_bin, inventory(pkg_bin.1, json!([]), json!([])), |_| {})
}

pub(crate) fn opts() -> NvxOpts {
    NvxOpts {
        trust_policy: tree(REAL_POLICY),
        kernel_min: "5.15".into(),
        memory_bytes: 64 << 20,
        cpu_milli: 500,
        security_version: 1,
        license_spdx: "LicenseRef-nv-stx".into(),
    }
}

pub(crate) fn ids() -> Identities {
    crate::core_nvx::load_identities(&tree(REAL_POLICY)).unwrap()
}

pub(crate) fn platform() -> (PlatformFacts, u64) {
    platform_from_json(&serde_json::from_slice(&std::fs::read(tree(PLATFORM)).unwrap()).unwrap())
        .unwrap()
}

pub(crate) struct Keys {
    root: Ed25519KeyPair,
    publisher: Ed25519KeyPair,
    builder: Ed25519KeyPair,
}

pub(crate) fn keys() -> Keys {
    let k = |s: &[u8]| Ed25519KeyPair::from_seed_unchecked(&sha256(s)).unwrap();
    Keys {
        root: k(b"package-provider test root"),
        publisher: k(b"package-provider test publisher"),
        builder: k(b"package-provider test builder"),
    }
}

fn key_json(id: &str, pk: &[u8]) -> Value {
    json!({"key_id": id, "alg": "ed25519", "public_key": b64_encode(pk),
           "fingerprint": format!("sha256:{}", hex(&sha256(pk)))})
}

const PUB_KEY_ID: &str = "fixture-prerelease-publisher";
const BLD_KEY_ID: &str = "fixture-prerelease-builder";

/// The `fixture`-class copy of the committed pre-release policy: every key entry (roots, publisher keys, builder
/// keys) swapped for an in-memory key and `policy_class` set to `fixture`, which a `fixture-` key requires (F83).
/// Publishers, kinds, classes, builders, repositories, freshness and anti-rollback are the real file's.
fn fixture_copy(real: &Value, k: &Keys) -> Value {
    let mut c = real.clone();
    c["policy_class"] = json!("fixture");
    for (i, r) in c["roots"].as_array_mut().unwrap().iter_mut().enumerate() {
        *r = key_json(
            &format!("fixture-prerelease-root-{i}"),
            k.root.public_key().as_ref(),
        );
    }
    for p in c["publishers"].as_array_mut().unwrap() {
        for kk in p["keys"].as_array_mut().unwrap() {
            *kk = key_json(PUB_KEY_ID, k.publisher.public_key().as_ref());
        }
    }
    for b in c["builders"].as_array_mut().unwrap() {
        for kk in b["keys"].as_array_mut().unwrap() {
            *kk = key_json(BLD_KEY_ID, k.builder.public_key().as_ref());
        }
    }
    c
}

/// `v` without what the copy is allowed to change: `policy_class` and each key entry (kept as a count).
fn rules(v: &Value) -> Value {
    let mut c = v.clone();
    let o = c.as_object_mut().unwrap();
    o.remove("policy_class");
    let n = o["roots"].as_array().unwrap().len();
    o.insert("roots".into(), json!(n));
    for list in ["publishers", "builders"] {
        for e in o.get_mut(list).unwrap().as_array_mut().unwrap() {
            let n = e["keys"].as_array().unwrap().len();
            e["keys"] = json!(n);
        }
    }
    c
}

pub(crate) fn fixture_policy(k: &Keys) -> (Value, TrustPolicy) {
    let v = fixture_copy(&real_policy_value(), k);
    let p = TrustPolicy::from_json(&serde_json::to_vec(&v).unwrap()).unwrap();
    (v, p)
}

/// One ustar entry as `nvx-sign.py`'s `tar_entry` writes it.
fn tar_entry(path: &str, data: &[u8]) -> Vec<u8> {
    let mut h = [0u8; 512];
    let put = |h: &mut [u8; 512], o: usize, v: &[u8]| h[o..o + v.len()].copy_from_slice(v);
    let octal = |n: u64, width: usize| format!("{n:0w$o}\0", w = width - 1).into_bytes();
    put(&mut h, 0, path.as_bytes());
    put(&mut h, 100, &octal(0o644, 8));
    put(&mut h, 108, &octal(0, 8));
    put(&mut h, 116, &octal(0, 8));
    put(&mut h, 124, &octal(data.len() as u64, 12));
    put(&mut h, 136, &octal(0, 12));
    h[156] = b'0';
    put(&mut h, 257, b"ustar\0");
    put(&mut h, 263, b"00");
    h[148..156].copy_from_slice(b"        ");
    let sum: u32 = h.iter().map(|b| u32::from(*b)).sum();
    put(&mut h, 148, format!("{sum:06o}\0 ").as_bytes());
    let mut e = h.to_vec();
    e.extend_from_slice(data);
    e.resize(e.len() + (512 - data.len() % 512) % 512, 0);
    e
}

fn envelope(t: &str, body: &[u8], key_id: &str, kp: &Ed25519KeyPair) -> Vec<u8> {
    jcs(&json!({"payloadType": t, "payload": b64_encode(body),
                "signatures": [{"keyid": key_id, "sig": b64_encode(kp.sign(&pae(t, body)).as_ref())}]}))
    .unwrap()
}

/// `nvx-sign.py sign` over the request and the unsigned `.nvx`, with the in-memory keys.
pub(crate) fn sign(request: &Value, unsigned: &[u8], k: &Keys) -> Vec<u8> {
    let mbytes = b64_decode(request["manifest"].as_str().unwrap()).unwrap();
    let m: Value = serde_json::from_slice(&mbytes).unwrap();
    let rel = jcs(&json!({
        "schema": "nv-stx.release-statement.v1", "artifact_digest": request["artifact_digest"],
        "artifact_kind": m["artifact_kind"], "name": m["name"], "version": m["version"],
        "security_version": m["security_version"], "release_id": m["release_id"]
    }))
    .unwrap();
    let prov = b64_decode(request["provenance"].as_str().unwrap()).unwrap();
    let mut out = unsigned[..unsigned.len() - 1024].to_vec();
    out.extend(tar_entry(
        "signatures/000.dsse.json",
        &envelope(RELEASE_STATEMENT_TYPE, &rel, PUB_KEY_ID, &k.publisher),
    ));
    out.extend(tar_entry(
        "signatures/001.dsse.json",
        &envelope(PROVENANCE_TYPE, &prov, BLD_KEY_ID, &k.builder),
    ));
    out.extend([0u8; 1024]);
    out
}

/// A scratch output directory.
pub(crate) fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("package-provider-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// What the producer writes for `inst` from `d`: (unsigned `.nvx`, request, `.nvx` name).
fn produce(inst: &Instance, d: &ProviderDist, tag: &str) -> (Vec<u8>, Value, String) {
    let out = scratch(tag);
    let (template, files) = assemble(inst, d, &ids(), &opts()).unwrap();
    let name = file_name(&template).unwrap();
    crate::core_nvx::write_unsigned(&out, &name, template, &files, &ids(), "package-provider")
        .unwrap();
    let nvx = std::fs::read(out.join(&name)).unwrap();
    let req: Value =
        serde_json::from_slice(&std::fs::read(out.join("signing-request.json")).unwrap()).unwrap();
    let _ = std::fs::remove_dir_all(&out);
    (nvx, req, name)
}

/// The same release with the manifest template edited, written unsigned and its request (a DENY mutant: the
/// producer never writes it, the test does, through the same request writer).
fn produce_edited(d: &ProviderDist, tag: &str, edit: impl FnOnce(&mut Value)) -> (Vec<u8>, Value) {
    let out = scratch(tag);
    let (template, files) = assemble(instance("cp-023").unwrap(), d, &ids(), &opts()).unwrap();
    let mut v = serde_json::to_value(&template).unwrap();
    edit(&mut v);
    let template: ArtifactManifest = serde_json::from_value(v).unwrap();
    crate::core_nvx::write_unsigned(&out, "mutant.nvx", template, &files, &ids(), "test").unwrap();
    let nvx = std::fs::read(out.join("mutant.nvx")).unwrap();
    let req: Value =
        serde_json::from_slice(&std::fs::read(out.join("signing-request.json")).unwrap()).unwrap();
    let _ = std::fs::remove_dir_all(&out);
    (nvx, req)
}

pub(crate) fn verdict(
    blob: &[u8],
    trust: &TrustPolicy,
) -> Result<nv_stx_package::Verified, VerifyError> {
    let (pf, budget) = platform();
    production_verify(blob, trust, &pf, budget, now(), None).unwrap()
}

pub(crate) fn refusal(r: Result<nv_stx_package::Verified, VerifyError>) -> (DepCode, String) {
    let e = r.expect_err("a refusal");
    let j = e.rejection().expect("a verdict, not NO DATA");
    (j.code, j.detail.clone())
}

// ------------------------------------------------------------------------------------------------ the policy copy

/// XO ruling 1: the fixture copy differs from the committed pre-release policy only in its keys (and the class a
/// `fixture-` key needs). This reads the real file from the tree, so a change to the shipped policy's publishers,
/// kinds, classes, builders, repositories, freshness or anti-rollback, or to `fixture_copy`, turns it red.
#[test]
fn the_fixture_policy_copy_keeps_every_rule_of_the_real_policy() {
    let real = real_policy_value();
    let k = keys();
    let copy = fixture_copy(&real, &k);
    assert_eq!(
        rules(&copy),
        rules(&real),
        "the copy's rules drifted from {REAL_POLICY}"
    );
    // DENY half: a copy that drops a kind the real file admits is caught by the same comparison
    let mut drifted = copy.clone();
    drifted["publishers"][0]["allowed_kinds"]
        .as_array_mut()
        .unwrap()
        .retain(|x| x != "provider");
    assert_ne!(
        rules(&drifted),
        rules(&real),
        "DENY: a dropped kind is drift"
    );
    // the swapped parts are exactly the keys and the class, and the copy loads as a fixture policy
    assert_eq!(real["policy_class"], "pre-release");
    let p = TrustPolicy::from_json(&serde_json::to_vec(&copy).unwrap()).unwrap();
    assert_eq!(p.policy_class, PolicyClass::Fixture);
    for list in ["publishers", "builders"] {
        for e in copy[list].as_array().unwrap() {
            for kk in e["keys"].as_array().unwrap() {
                assert!(kk["key_id"].as_str().unwrap().starts_with("fixture-"));
            }
        }
    }
    // the provider kind and class the producer emits are admitted by the real file's publisher
    let publisher = &real["publishers"][0];
    assert!(
        publisher["allowed_kinds"]
            .as_array()
            .unwrap()
            .contains(&json!("provider"))
    );
    assert!(
        publisher["allowed_classes"]
            .as_array()
            .unwrap()
            .contains(&json!("product-service-provider"))
    );
}

// ------------------------------------------------------------------------------------------------ ALLOW

/// ALLOW: the produced and signed cp-023, cp-020, authn-reference and cp-006 releases are admitted in production under
/// the fixture copy, with the signature and the provenance verified, V8-V12 passing at step 8 under node authority and
/// the interim node ceilings. PRESERVE pairing: the same artifact under the real pre-release policy is refused at step 10 (the
/// in-memory key is not the policy's), so the admission rests on the signature, not on a skipped check.
#[test]
fn the_produced_and_signed_provider_is_admitted() {
    let k = keys();
    let (policy_value, policy) = fixture_policy(&k);
    for (inst, pb) in [
        ("cp-023", CP023),
        ("cp-020", CP020),
        ("authn-reference", AUTHN),
        ("cp-006", CP006),
    ] {
        let inst = instance(inst).unwrap();
        let (unsigned, req, name) = produce(inst, &dist(pb), inst.name);
        let signed = sign(&req, &unsigned, &k);
        let v =
            verdict(&signed, &policy).unwrap_or_else(|e| panic!("{}: refused: {e:?}", inst.name));
        assert_eq!(
            v.artifact_digest_text(),
            req["artifact_digest"].as_str().unwrap()
        );
        assert_eq!(v.signature_status, SignatureStatus::Verified);
        assert_eq!(v.provenance_status, ProvenanceStatus::Verified);
        assert_eq!(v.builder.as_deref(), Some("nv-stx-prerelease-fleet-signer"));
        let real = TrustPolicy::from_json(&std::fs::read(tree(REAL_POLICY)).unwrap()).unwrap();
        let (code, _) = refusal(verdict(&signed, &real));
        assert_eq!(code.step(), 10, "{}: {code:?}", inst.name);
        sample(&name, &signed, "ok", &req);
        sample(
            "fixture-copy.trust-policy.json",
            &serde_json::to_vec(&policy_value).unwrap(),
            "",
            &Value::Null,
        );
    }
}

/// The second oracle's inputs (`tools/fixture-ref/nvx.py verify`; the evidence manifest runs it): `bytes` as `name`
/// and, for an artifact, `name.expect.json` with the verdict the Rust verifier gave, the trusted time and the digest.
/// Only when `NV_STX_NVX_SAMPLE_OUT` is set (an `NV_STX_*` name, so remote-cargo passes it; relative to the tree root).
fn sample(name: &str, bytes: &[u8], expect: &str, req: &Value) {
    let Ok(dir) = std::env::var("NV_STX_NVX_SAMPLE_OUT") else {
        return;
    };
    let dir = crate::root().join(dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(name), bytes).unwrap();
    if !expect.is_empty() {
        let e = json!({"expect": expect, "now": now(), "artifact_digest": req["artifact_digest"]});
        std::fs::write(
            dir.join(format!("{name}.expect.json")),
            serde_json::to_vec(&e).unwrap(),
        )
        .unwrap();
    }
}

// ------------------------------------------------------------------------------------------------ DENY

/// DENY (SEAM-16 V10, `manifest_inconsistent`): the produced manifest with its `extension` object removed is refused
/// at step 8, though `privileges` still parses and the signature is valid. PRESERVE: the unedited manifest passes
/// (the ALLOW test, and the identity edit here).
#[test]
fn deny_v10_the_manifest_without_extension_is_refused() {
    let k = keys();
    let (_, policy) = fixture_policy(&k);
    let d = dist(CP023);
    let (same, req) = produce_edited(&d, "same", |_| {});
    assert!(verdict(&sign(&req, &same, &k), &policy).is_ok(), "PRESERVE");
    let (nvx, req) = produce_edited(&d, "no-ext", |v| {
        v.as_object_mut().unwrap().remove("extension");
    });
    let signed = sign(&req, &nvx, &k);
    let (code, detail) = refusal(verdict(&signed, &policy));
    assert_eq!(code, DepCode::ExtPackageRejected, "{detail}");
    assert!(
        detail.starts_with("manifest_inconsistent:") && detail.contains("no extension object"),
        "{detail}"
    );
    sample("mutant-no-extension.nvx", &signed, code.as_str(), &req);
}

/// DENY (SEAM-16 0.4 §3.4.2, V10 `PrivilegesMismatch`): a `privileges` that is not the projection of `extension` is
/// refused when the request widens it: an unsafe exception, a capability or an egress profile.
#[test]
fn deny_v10_a_privileges_other_than_the_projection_is_refused() {
    let k = keys();
    let (_, policy) = fixture_policy(&k);
    let d = dist(CP023);
    let edits: [(&str, Edit<Value>); 3] = [
        ("unsafe_exception", |v| {
            v["privileges"]["unsafe_exception"] = json!(true)
        }),
        ("capabilities", |v| {
            v["privileges"]["capabilities"] = json!(["metadata.read"])
        }),
        ("egress_profiles", |v| {
            v["privileges"]["egress_profiles"] = json!(["sink"])
        }),
    ];
    for (what, edit) in edits {
        let (nvx, req) = produce_edited(&d, what, edit);
        let signed = sign(&req, &nvx, &k);
        let (code, detail) = refusal(verdict(&signed, &policy));
        assert_eq!(code, DepCode::ExtPackageRejected, "{what}: {detail}");
        assert!(detail.contains("canonical projection"), "{what}: {detail}");
        sample(
            &format!("mutant-privileges-{what}.nvx"),
            &signed,
            code.as_str(),
            &req,
        );
    }
}

/// The producer refuses a dist output it must not release: a dirty or development build, a failpoint build, an
/// example record, another package's record, unbound bytes, an undeclared native dependency, a profile flag the
/// record contradicts. PRESERVE: the clean record passes, and the matching flag too.
#[test]
fn the_producer_refuses_a_dist_output_it_must_not_release() {
    let ok = |d: &ProviderDist, flag: Option<&str>| check_dist(d, CP023.0, CP023.1, flag);
    assert!(ok(&dist(CP023), None).ok(), "PRESERVE");
    assert!(
        ok(&dist(CP023), Some("generic-host")).ok(),
        "PRESERVE: a matching flag"
    );
    let inv = || inventory(CP023.1, json!([]), json!([]));
    let cases: [(&str, Edit<BuildRecord>); 7] = [
        ("clean release builds only", |r| r.source.dirty = true),
        ("clean release builds only", |r| r.profile = "dev".into()),
        ("development_only", |r| {
            r.features = vec!["failpoints".into()]
        }),
        ("expected nv-stx-cp-023-admin", |r| {
            r.package = "nv-stx-cp-020-rack-telemetry".into()
        }),
        ("artifact_class", |r| r.artifact_class = "ws".into()),
        ("binary.sha256", |r| r.binary.sha256 = "00".repeat(32)),
        ("outside the base set", |r| {
            r.binary.needed.push("libssl.so.3".into())
        }),
    ];
    for (want, edit) in cases {
        let f = ok(&dist_with(CP023, inv(), edit), None);
        assert!(f.has(want), "want {want:?} in {:?}", f.errors);
    }
    let f = ok(&dist(CP023), Some("bluefield"));
    assert!(
        f.has("is not the build record's generic-host"),
        "{:?}",
        f.errors
    );
    let mut d = dist(CP023);
    d.inventory = inventory(
        CP023.1,
        json!([]),
        json!([{"crate": "x", "version": "1.0.0"}]),
    );
    assert!(
        ok(&d, None).has("unsafe_inventory.sha256"),
        "the inventory is bound too"
    );
}

// ------------------------------------------------------------------------------------------------ the shape

/// The manifest the SEAM-16 owner approved (nv-stx6, 10 November 2026), field by field; `privileges` is the
/// projection. A field change is one edit in `extension` (or `assemble`) and one here.
#[test]
fn the_manifest_has_the_approved_shape() {
    for (name, pb, kind) in [
        ("cp-023", CP023, "management-handler"),
        ("cp-020", CP020, "general"),
        ("cp-006", CP006, "general"),
    ] {
        let inst = instance(name).unwrap();
        let (nvx, req, file) = produce(inst, &dist(pb), &format!("shape-{name}"));
        let mbytes = b64_decode(req["manifest"].as_str().unwrap()).unwrap();
        assert_eq!(
            req["artifact_digest"],
            format!("sha256:{}", sha256_hex(&mbytes)).as_str()
        );
        assert!(nvx.windows(mbytes.len()).any(|w| w == mbytes.as_slice()));
        assert_eq!(file, format!("{}_0.1.0_amd64.nvx", pb.0));
        let m: Value = serde_json::from_slice(&mbytes).unwrap();
        assert_eq!(m["artifact_kind"], "provider");
        assert_eq!(m["execution_class"], "product-service-provider");
        assert_eq!(m["name"], pb.0);
        assert_eq!(m["publisher"]["id"], "nv-stx-prerelease");
        assert_eq!(m["abi"], json!({}));
        assert_eq!(m["units"], json!([]), "no unit files");
        assert_eq!(m["dependencies"], json!([]));
        assert_eq!(m["development_only"], false);
        assert_eq!(m["target"]["deployment_profile"], "generic-host");
        assert_eq!(m["target"]["cpu_features"], json!(["aes", "sse4.2"]));
        let entry = format!("bin/{}", pb.1);
        assert_eq!(
            m["entrypoints"],
            json!([{"name": pb.1, "path": entry, "kind": "service"}])
        );
        // the #1833 installer reads bin/<entrypoint> as a 0555 file listed in files[]
        assert!(
            m["files"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["path"] == entry.as_str() && f["mode"] == "0555")
        );
        assert_eq!(m["config"]["descriptor_path"], DESCRIPTOR_PATH);
        let x = &m["extension"];
        assert_eq!(x["class"], "product-service");
        assert_eq!(x["product_service_kind"], kind);
        assert_eq!(
            x["hosting"],
            json!({"modes": ["provider-process"], "entry": pb.1})
        );
        assert_eq!(x["provides"], json!([]));
        assert_eq!(x["capabilities"], json!([]));
        // S4.20 P1b-3b2: cp-023 alone declares the host tick, 30 s, with the five intake operations
        if name == "cp-023" {
            assert_eq!(x["tick_s"], 30);
            let names: Vec<&str> = x["tick_capabilities"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| {
                    assert_eq!(c["version"], "1");
                    c["name"].as_str().unwrap()
                })
                .collect();
            assert_eq!(
                names,
                [
                    "outbox.consumer_read",
                    "outbox.consumer_ack",
                    "records.commit",
                    "outbox.consumer_namespaces",
                    "records.read"
                ]
            );
        } else {
            assert!(x.get("tick_s").is_none() && x.get("tick_capabilities").is_none());
        }
        assert_eq!(
            x["properties"],
            json!({"deterministic": false, "range_independent": false, "streaming": false})
        );
        assert_eq!(
            x["unsafe_inventory"],
            json!({"forbid_unsafe": true, "unsafe_crates": [], "ffi": []})
        );
        assert_eq!(
            m["privileges"],
            json!({"class": "product-service", "capabilities": [], "egress_profiles": [],
                   "native_operations": [], "unsafe_exception": false})
        );
        // the provenance names this artifact, its revision and the policy's builder and repository
        let p: Value =
            serde_json::from_slice(&b64_decode(req["provenance"].as_str().unwrap()).unwrap())
                .unwrap();
        assert_eq!(p["subject"][0]["name"], file.as_str());
        assert_eq!(
            p["subject"][0]["digest"]["sha256"],
            sha256_hex(&mbytes).as_str()
        );
        assert_eq!(
            p["predicate"]["runDetails"]["builder"]["id"],
            "nv-stx-prerelease-fleet-signer"
        );
    }
}

/// F1 (EX-D0-04 generic host, SEAM-19 §3.4): cp-023's, authn-reference's and cp-006's releases each pack their
/// account's `sysusers.d` fragment, the bytes of `packaging/providers/<instance>/sysusers.d/nv-stx-provider.conf` read from the
/// tree here (not the `include_bytes!` the producer uses), listed 0444 in `files[]` at the path `nv-stx-helper` reads:
/// `nv_stx_config::core_layout::RELEASE_SYSUSERS`, read from that crate's source because xtask may not link it.
/// cp-020's release packs none, so an installed older helper (which refuses a cp-020 fragment) still installs it; the
/// helper creates `nvstx-cp020` at cp-020's Start. Which accounts the helper requires, with which groups, is the
/// helper's own test (`nv-stx-helper` `release_sysusers_tests`).
#[test]
fn the_release_packs_its_sysusers_fragment() {
    let src = std::fs::read_to_string(tree("crates/nv-stx-config/src/core_layout.rs")).unwrap();
    assert!(
        src.contains(&format!(
            "pub const RELEASE_SYSUSERS: &str = \"{SYSUSERS_PATH}\";"
        )),
        "SYSUSERS_PATH is not nv-stx-config's RELEASE_SYSUSERS"
    );
    for (name, pb, packed) in [
        ("cp-023", CP023, true),
        ("authn-reference", AUTHN, true),
        ("cp-020", CP020, false),
        ("cp-006", CP006, true),
    ] {
        let inst = instance(name).unwrap();
        let (nvx, req, _) = produce(inst, &dist(pb), &format!("sysusers-{name}"));
        let m: Value =
            serde_json::from_slice(&b64_decode(req["manifest"].as_str().unwrap()).unwrap())
                .unwrap();
        let listed: Vec<&Value> = m["files"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["path"] == SYSUSERS_PATH)
            .collect();
        if !packed {
            assert!(listed.is_empty(), "{name}: no fragment");
            continue;
        }
        let want = std::fs::read(tree(&format!(
            "packaging/providers/{name}/sysusers.d/nv-stx-provider.conf"
        )))
        .unwrap();
        assert_eq!(listed.len(), 1, "{name}: one fragment");
        assert_eq!(listed[0]["mode"], "0444", "{name}");
        assert_eq!(listed[0]["size"], want.len(), "{name}");
        assert_eq!(listed[0]["sha256"], sha256_hex(&want).as_str(), "{name}");
        assert!(
            nvx.windows(want.len()).any(|w| w == want.as_slice()),
            "{name}: the .nvx carries the fragment's bytes"
        );
    }
}

/// D3 and nv-stx6's ruling 4: the inventory maps to `unsafe_inventory`; a first-party unsafe crate makes
/// `forbid_unsafe` false (an unsafe exception the projection then carries), and each third-party native crate is one
/// `ffi[]` entry whose reason names only the crate and its version. A reason that would not be plain text, or a path,
/// is refused.
#[test]
fn the_unsafe_inventory_maps_to_the_extension() {
    let native = json!([{"crate": "aws-lc-sys", "version": "0.30.0", "links": "aws_lc_0_30_0",
                         "library": "vendored native code (vendor/rust/x)"}]);
    let u = unsafe_inventory(&inventory("b", json!([]), native)).unwrap();
    assert!(u.forbid_unsafe);
    assert!(u.unsafe_crates.is_empty());
    assert_eq!(
        u.ffi,
        vec![FfiDecl {
            library: "aws_lc_0_30_0".into(),
            reason: "statically linked third-party native code: aws-lc-sys 0.30.0".into(),
        }]
    );
    let first =
        json!([{"crate": "nv-stx-transport", "policy": "allowlist", "modules": ["buffer::raw"]}]);
    let u = unsafe_inventory(&inventory("b", first, json!([]))).unwrap();
    assert!(
        !u.forbid_unsafe,
        "a first-party unsafe crate is an unsafe exception"
    );
    let x = extension(
        instance("cp-023").unwrap(),
        "b",
        &inventory("b", json!([{"crate": "c"}]), json!([])),
    )
    .unwrap();
    let Value::Object(map) = x.to_value().unwrap() else {
        panic!()
    };
    assert_eq!(
        privileges_projection(&map, "product-service").unwrap()["unsafe_exception"],
        true
    );
    // no links name: the crate name is the library
    let u = unsafe_inventory(&inventory(
        "b",
        json!([]),
        json!([{"crate": "zstd-sys", "version": "2.0.0"}]),
    ))
    .unwrap();
    assert_eq!(u.ffi[0].library, "zstd-sys");
    for bad in ["1/../x", "1{x}", "1\u{200b}"] {
        let inv = inventory("b", json!([]), json!([{"crate": "c", "version": bad}]));
        assert!(unsafe_inventory(&inv).is_err(), "{bad:?}");
    }
}

/// The instance table against the tree: each instance resolves through its crate's `cp` and `link-mode` metadata to
/// its one `[[bin]]`, and its `product_service_kind` matches the `FAMILY` the crate's provider announces in HELLO.
#[test]
fn the_instances_resolve_to_their_provider_crates() {
    let ws = Workspace::load(&crate::root()).expect("workspace loads (harness)");
    // PRESERVE (non-vacuous): the workspace was read
    assert!(ws.pkgs.contains_key("xtask"), "harness: empty workspace");
    assert_eq!(
        resolve(&ws, instance("cp-023").unwrap()).unwrap(),
        (CP023.0.to_owned(), CP023.1.to_owned())
    );
    assert_eq!(
        resolve(&ws, instance("cp-020").unwrap()).unwrap(),
        (CP020.0.to_owned(), CP020.1.to_owned())
    );
    // S4.22: cp-006 by its `cp` key
    assert_eq!(
        resolve(&ws, instance("cp-006").unwrap()).unwrap(),
        (CP006.0.to_owned(), CP006.1.to_owned())
    );
    // S4.7: authn-reference has no `cp` key and is selected by its package name; its kind is nv-stx6's ruling 3
    assert_eq!(
        resolve(&ws, instance("authn-reference").unwrap()).unwrap(),
        (AUTHN.0.to_owned(), AUTHN.1.to_owned())
    );
    assert!(ws.pkgs[AUTHN.0].meta_str("cp").is_none());
    assert_eq!(
        instance("authn-reference").unwrap().kind,
        ProductServiceKind::AuthenticationProvider
    );
    for (inst, src, family) in [
        (
            "cp-023",
            "providers/cp-023-admin/src/provider.rs",
            "nv-stx.mgmt-handler.v1",
        ),
        (
            "cp-020",
            "providers/cp-020-rack-telemetry/src/provider.rs",
            "nv-stx.telemetry.v1",
        ),
        (
            "cp-006",
            "providers/cp-006-telemetry-export/src/provider.rs",
            "nv-stx.telemetry-export.v1",
        ),
    ] {
        let text = std::fs::read_to_string(tree(src)).unwrap();
        let want = format!("pub const FAMILY: (&str, u32, u32) = (\"{family}\", ");
        assert!(text.contains(&want), "{src}: FAMILY is not {family}");
        let kind = instance(inst).unwrap().kind;
        let expect = if family == "nv-stx.mgmt-handler.v1" {
            ProductServiceKind::ManagementHandler
        } else {
            ProductServiceKind::General
        };
        assert_eq!(kind, expect, "{inst}");
    }
    // DENY: an unknown instance and a package that is not a provider process
    assert!(instance("cp-021").is_none());
    let mut ws2 = ws;
    if let Some(p) = ws2.pkgs.get_mut(CP023.0)
        && let Some(m) = p.meta.as_mut()
    {
        m["link-mode"] = json!("static");
    }
    assert!(resolve(&ws2, instance("cp-023").unwrap()).is_err());
}

/// nv-stx3's selector rule: a crate with `cp` is matched only by a `Cp` row and one without only by a `Package` row;
/// a row that matches no crate and a crate that two rows select are both refused.
#[test]
fn the_instance_selector_refuses_no_match_and_two_rows() {
    let ws = Workspace::load(&crate::root()).expect("workspace loads (harness)");
    assert!(
        ws.pkgs.contains_key(CP023.0),
        "harness: cp-023 is in the tree"
    );
    // DENY: a row matching no crate (an unknown package, and a Package row naming a crate that has a `cp` key)
    for select in [
        Selector::Package("nv-stx-no-such-provider"),
        Selector::Package(CP023.0),
        Selector::Cp("CP-999"),
    ] {
        let row = Instance {
            name: "probe",
            select,
            kind: ProductServiceKind::General,
            sysusers: None,
        };
        let e = resolve_in(&ws, &[row], &row).unwrap_err();
        assert!(
            format!("{e:#}").contains("0 packages match"),
            "{select:?}: {e:#}"
        );
    }
    // DENY: two rows selecting one crate (cp-023's row and a second Cp row with its value)
    let twin = Instance {
        name: "cp-023-twin",
        select: Selector::Cp("CP-023"),
        kind: ProductServiceKind::ManagementHandler,
        sysusers: None,
    };
    let rows = [*instance("cp-023").unwrap(), twin];
    let e = resolve_in(&ws, &rows, &rows[0]).unwrap_err();
    assert!(
        format!("{e:#}").contains("selected by the instance rows"),
        "{e:#}"
    );
    // ALLOW: the real table resolves each row to exactly one crate selected by no other row
    for inst in &INSTANCES {
        resolve_in(&ws, &INSTANCES, inst).unwrap_or_else(|e| panic!("{}: {e:#}", inst.name));
    }
}

/// The stamp gate is `xtask dist`'s (SEAM-01 §3.21, plan-check A5): a tree with a pending changelog fragment passes it
/// (the run goes on and fails reading the missing dist output), as a stamped tree does; owner ruling R3's strict form
/// is `package-core`'s alone (its CT-WS-69 test refuses the same pending tree).
#[test]
fn package_provider_takes_dist_s_stamp_gate() {
    use crate::seam_stamp::fragment_path;
    use crate::seam_stamp::testutil::{row, synth};
    let s = synth("package-provider-stamps");
    let o = Opts {
        instance: "no-such-instance".into(),
        dist: s.0.join("no-dist"),
        out: s.0.join("out"),
        deployment_profile: None,
        nvx: opts(),
    };
    let past_gate = |o: &Opts| {
        let e = run(&s.0, o).expect_err("the run goes past the stamp gate");
        assert!(format!("{e:#}").contains("unknown instance"), "{e:#}");
    };
    past_gate(&o);
    s.w(
        &fragment_path("SEAM-07", "0.11", "01-next"),
        &format!("{}\n", row("0.11", "Next")),
    );
    past_gate(&o);
}

/// `verify-nvx`'s platform reader accepts the committed platform fixtures and refuses an unknown key.
#[test]
fn the_platform_reader_takes_the_fixture_format() {
    for f in ["platform-generic-x86_64-nvme.json", "platform-fixture.json"] {
        let v: Value = serde_json::from_slice(
            &std::fs::read(tree(&format!("schemas/formats/fixtures/artifact/{f}"))).unwrap(),
        )
        .unwrap();
        assert!(platform_from_json(&v).is_ok(), "{f}");
        let mut extra = v.clone();
        extra["surprise"] = json!(1);
        assert!(platform_from_json(&extra).is_err(), "{f}: unknown key");
    }
}

// ------------------------------------------------------------------------------------------------ CT-DEP-13

/// `sign` with each part chosen: the release statement signed by `publisher` under `pub_id`, and the provenance
/// envelope over `prov` (`None`: no provenance envelope at all).
fn sign_parts(
    request: &Value,
    unsigned: &[u8],
    pub_id: &str,
    publisher: &Ed25519KeyPair,
    prov: Option<&[u8]>,
    k: &Keys,
) -> Vec<u8> {
    let mbytes = b64_decode(request["manifest"].as_str().unwrap()).unwrap();
    let m: Value = serde_json::from_slice(&mbytes).unwrap();
    let rel = jcs(&json!({
        "schema": "nv-stx.release-statement.v1", "artifact_digest": request["artifact_digest"],
        "artifact_kind": m["artifact_kind"], "name": m["name"], "version": m["version"],
        "security_version": m["security_version"], "release_id": m["release_id"]
    }))
    .unwrap();
    let mut out = unsigned[..unsigned.len() - 1024].to_vec();
    out.extend(tar_entry(
        "signatures/000.dsse.json",
        &envelope(RELEASE_STATEMENT_TYPE, &rel, pub_id, publisher),
    ));
    if let Some(p) = prov {
        out.extend(tar_entry(
            "signatures/001.dsse.json",
            &envelope(PROVENANCE_TYPE, p, BLD_KEY_ID, &k.builder),
        ));
    }
    out.extend([0u8; 1024]);
    out
}

/// CT-DEP-13 at unit level (SEAM-19 §10; S5.3, WP-D4-03's DEV-4 part): the production policy matrix over one
/// release produced by `package-provider` and signed as `nvx-sign.py` signs it. ALLOW: the valid signed artifact is
/// admitted. DENY, each with exactly its one `DEP_*` code: unsigned, wrong signer (an unlisted key, and a forgery under
/// the listed key id), wrong kind for the signer, revoked
/// digest, revoked key, stale freshness, missing provenance, mismatched provenance, `development_only = true` and a
/// `security_version` below the floor. The oracle is the real verifier (`production_verify`); each mutant changes one
/// input, the policy or the artifact.
#[test]
fn ct_dep_13_the_production_policy_matrix() {
    let k = keys();
    let (pv, policy) = fixture_policy(&k);
    let (unsigned, req, _) = produce(instance("cp-023").unwrap(), &dist(CP023), "ct-dep-13");
    let prov = b64_decode(req["provenance"].as_str().unwrap()).unwrap();
    let signed = sign(&req, &unsigned, &k);
    let (pf, budget) = platform();
    let at = |blob: &[u8], p: &TrustPolicy, t: u64| {
        production_verify(blob, p, &pf, budget, t, None).unwrap()
    };
    let edited = |edit: &dyn Fn(&mut Value)| {
        let mut v = pv.clone();
        edit(&mut v);
        TrustPolicy::from_json(&serde_json::to_vec(&v).unwrap()).unwrap()
    };
    // ALLOW
    let v = at(&signed, &policy, now()).unwrap_or_else(|e| panic!("valid refused: {e:?}"));
    assert_eq!(v.signature_status, SignatureStatus::Verified);
    assert_eq!(v.provenance_status, ProvenanceStatus::Verified);

    let digest = req["artifact_digest"].as_str().unwrap().to_owned();
    let name =
        serde_json::from_slice::<Value>(&b64_decode(req["manifest"].as_str().unwrap()).unwrap())
            .unwrap()["name"]
            .as_str()
            .unwrap()
            .to_owned();
    let throwaway = Ed25519KeyPair::from_seed_unchecked(&sha256(b"ct-dep-13 throwaway")).unwrap();
    let other =
        crate::core_nvx::provenance("other.nvx", &"00".repeat(32), &"ab".repeat(20), &ids())
            .unwrap();
    let expires = pv["freshness"]["expires_at_s"].as_u64().unwrap();
    let (dev_unsigned, dev_req) = produce_edited(&dist(CP023), "ct-dep-13-dev", |m| {
        m["development_only"] = json!(true);
    });
    let cases: Vec<(&str, DepCode, Vec<u8>, TrustPolicy, u64)> = vec![
        (
            "unsigned",
            DepCode::SignatureRequired,
            unsigned.clone(),
            policy.clone(),
            now(),
        ),
        (
            "wrong signer: a key the policy does not list",
            DepCode::SignerNotTrusted,
            sign_parts(
                &req,
                &unsigned,
                "fixture-unlisted-publisher",
                &throwaway,
                Some(&prov),
                &k,
            ),
            policy.clone(),
            now(),
        ),
        (
            "wrong signer: a forgery under the listed key id",
            DepCode::SignerNotTrusted,
            sign_parts(&req, &unsigned, PUB_KEY_ID, &throwaway, Some(&prov), &k),
            policy.clone(),
            now(),
        ),
        (
            "wrong kind for the signer",
            DepCode::SignerNotTrusted,
            signed.clone(),
            edited(&|v| {
                v["publishers"][0]["allowed_kinds"]
                    .as_array_mut()
                    .unwrap()
                    .retain(|x| x != "provider")
            }),
            now(),
        ),
        (
            "revoked digest",
            DepCode::ArtifactRevoked,
            signed.clone(),
            edited(&|v| v["freshness"]["revoked_digests"] = json!([digest])),
            now(),
        ),
        (
            "revoked key",
            DepCode::ArtifactRevoked,
            signed.clone(),
            edited(&|v| v["freshness"]["revoked_keys"] = json!([PUB_KEY_ID])),
            now(),
        ),
        (
            "stale freshness",
            DepCode::RevocationStale,
            signed.clone(),
            policy.clone(),
            expires + 1,
        ),
        (
            "missing provenance",
            DepCode::ProvenanceInvalid,
            sign_parts(&req, &unsigned, PUB_KEY_ID, &k.publisher, None, &k),
            policy.clone(),
            now(),
        ),
        (
            "mismatched provenance",
            DepCode::ProvenanceInvalid,
            sign_parts(&req, &unsigned, PUB_KEY_ID, &k.publisher, Some(&other), &k),
            policy.clone(),
            now(),
        ),
        (
            "development_only",
            DepCode::DevOnlyArtifact,
            sign(&dev_req, &dev_unsigned, &k),
            policy.clone(),
            now(),
        ),
        (
            "security_version below the floor",
            DepCode::RollbackRefused,
            signed.clone(),
            edited(&|v| v["freshness"]["min_security_version"] = json!({ name.clone(): 2 })),
            now(),
        ),
    ];
    for (what, want, blob, p, t) in cases {
        let (code, detail) = refusal(at(&blob, &p, t));
        assert_eq!(code, want, "{what}: {detail}");
    }
}

/// S4.28 R2b: the two NVIDIA integration adapters are packaged like any provider. Each instance resolves by its package
/// name (no `cp` key) to its one `[[bin]]`, which is the entrypoint nv-stx-config's `INTERIM_PROVIDER_ENTRYPOINTS` and
/// `INTERIM_PROVIDER_UNITS` name (read from that crate's source: xtask may not link it); its kind is
/// `integration-adapter`; and its release packs its account's `sysusers.d` fragment (the tree's bytes, 0444, at
/// `SYSUSERS_PATH`), the fragment `nv-stx-helper`'s InstallRelease applies. DENY: an instance not in the table is
/// unknown, and the BMC adapter's instance resolves only to its neutral binary.
#[test]
fn the_integration_adapters_resolve_and_pack_their_account_fragment() {
    let ws = Workspace::load(&crate::root()).expect("workspace loads (harness)");
    let config = std::fs::read_to_string(tree("crates/nv-stx-config/src/bootstrap.rs")).unwrap();
    for (name, pkg_bin) in [
        ("nvi-06-dts", ("nv-stx-nvi-06-dts", "nv-stx-nvi-06-dts")),
        ("nvi-11-bmc", (NVI11_PACKAGE, "nv-stx-nvi-11-bmc")),
    ] {
        let inst = instance(name).unwrap();
        assert_eq!(inst.kind, ProductServiceKind::IntegrationAdapter, "{name}");
        assert_eq!(execution_class(inst.kind), "integration-adapter");
        assert_eq!(
            resolve(&ws, inst).unwrap(),
            (pkg_bin.0.to_owned(), pkg_bin.1.to_owned()),
            "{name}"
        );
        assert!(ws.pkgs[pkg_bin.0].meta_str("cp").is_none(), "{name}");
        for want in [
            format!("(\"{name}\", \"{}\"),", pkg_bin.1),
            format!("entrypoint: \"{}\",", pkg_bin.1),
            format!("socket: \"nv-stx-provider@{name}.socket\","),
        ] {
            assert!(config.contains(&want), "{name}: nv-stx-config lacks {want}");
        }
        let (nvx, req, _) = produce(inst, &dist(pkg_bin), &format!("adapter-{name}"));
        let m: Value =
            serde_json::from_slice(&b64_decode(req["manifest"].as_str().unwrap()).unwrap())
                .unwrap();
        assert_eq!(m["execution_class"], "integration-adapter", "{name}");
        let want = std::fs::read(tree(&format!(
            "packaging/providers/{name}/sysusers.d/nv-stx-provider.conf"
        )))
        .unwrap();
        let listed: Vec<&Value> = m["files"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["path"] == SYSUSERS_PATH)
            .collect();
        assert_eq!(listed.len(), 1, "{name}: one fragment");
        assert_eq!(listed[0]["mode"], "0444", "{name}");
        assert_eq!(listed[0]["sha256"], sha256_hex(&want).as_str(), "{name}");
        assert!(
            nvx.windows(want.len()).any(|w| w == want.as_slice()),
            "{name}: the .nvx carries the fragment's bytes"
        );
    }
    assert!(instance("nvi-07-flow").is_none());
    assert!(instance(NVI11_PACKAGE).is_none());
}
