//! `pack --dir … --release` tests (S4.23 T2 P4). The oracle is the real verifier (`nv_stx_package::verify_slice`,
//! SEAM-19 steps 2-14 with SEAM-16 V8-V12 at step 8), in production under node authority (the plugin form of
//! `POST /v1/system/plugin-installations` stages under the node's policy, `nv-stx-agent` `mgmt/package.rs`), never a
//! re-implementation. `tools/signing/test_nvx_sign.py` is the second: it signs the committed output of
//! [`the_committed_signer_fixture_is_this_producers_output`] with `nvx-sign.py` itself and verifies it with
//! `tools/fixture-ref/nvx.py`.
//!
//! Signing follows `tools/signing/nvx-sign.py` byte for byte, as `cargo xtask package-provider`'s tests do: the release
//! statement is derived from the request's manifest bytes, each DSSE envelope is JCS, and the envelopes are appended
//! to the unsigned `.nvx` as `signatures/NNN.dsse.json` before the end blocks. The keys are seeded in memory and
//! listed only in a `fixture`-class copy of `packaging/trust/pre-release.trust-policy.json` that swaps the keys and
//! nothing else: a `fixture-` key is never trusted under the pre-release policy itself (SEAM-19 INV-DEP-52).

use super::tests::{REV, elf, opts, record};
use super::*;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use nv_stx_package::dsse::{PROVENANCE_TYPE, RELEASE_STATEMENT_TYPE, b64_decode, b64_encode, pae};
use nv_stx_package::json::jcs;
use nv_stx_package::{ProvenanceStatus, SignatureStatus, VerifyError, sha256};
use std::path::Path;

/// The plugin this form exists for: CP-001's real author manifest.
const CP001_TOML: &str =
    include_str!("../../../../plugins/cp-001-notifications/nv-stx-plugin.toml");
const CP001: &str = "nv-stx-cp-001-notifications";
const REAL_POLICY: &str = "packaging/trust/pre-release.trust-policy.json";
/// The committed signer fixture (`tools/signing/test_nvx_sign.py` reads it).
const FIXTURE_DIR: &str = "tools/signing/fixtures/plugin-release";
const SBOM: &[u8] = b"{\"bomFormat\":\"CycloneDX\"}";
const INV: &[u8] = br#"{"artifact":"nv-stx-cp-001-notifications","first_party_unsafe":[],"third_party_native":[],"third_party_vendored":[]}"#;

fn tree(p: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").join(p)
}

fn real_policy_value() -> Value {
    serde_json::from_slice(&std::fs::read(tree(REAL_POLICY)).unwrap()).unwrap()
}

fn real_policy() -> TrustPolicy {
    TrustPolicy::from_json(&std::fs::read(tree(REAL_POLICY)).unwrap()).unwrap()
}

/// Trusted time inside the committed policy's freshness window.
fn now() -> u64 {
    real_policy_value()["freshness"]["issued_at_s"]
        .as_u64()
        .unwrap()
        + 60
}

/// A clean card release record of CP-001's binary that binds the binary, the SBOM and the inventory; `edit` mutates it.
fn release_record(bin: &[u8], edit: impl FnOnce(&mut Value)) -> Vec<u8> {
    let mut r: Value = serde_json::from_slice(&record(CP001, bin)).unwrap();
    r["sbom"]["sha256"] = json!(hex(&sha256(SBOM)));
    r["unsafe_inventory"]["sha256"] = json!(hex(&sha256(INV)));
    edit(&mut r);
    serde_json::to_vec(&r).unwrap()
}

fn checked() -> Value {
    crate::check::check_text(CP001_TOML, true).unwrap()
}

fn want() -> ReleaseWant<'static> {
    ReleaseWant {
        name: CP001,
        version: "0.1.0",
        target: crate::build::PLUGIN_TARGET,
        deployment_profile: None,
    }
}

fn release_opts() -> PackOpts {
    PackOpts {
        security_version: 1,
        license: "LicenseRef-nv-stx".into(),
        ..opts()
    }
}

/// What `pack --release` produces for CP-001 from a dist output whose record is `rec`, under `policy`.
fn produce(bin: &[u8], rec: &[u8], policy: &TrustPolicy) -> Result<Release, Failure> {
    let d = DistInputs {
        artifact: CP001,
        binary: bin,
        build_record: rec,
        sbom: SBOM,
        unsafe_inventory: INV,
    };
    release_package(&d, &checked(), "1", &release_opts(), policy, &want())
}

struct Keys {
    root: Ed25519KeyPair,
    publisher: Ed25519KeyPair,
    builder: Ed25519KeyPair,
}

fn key(seed: &[u8]) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&sha256(seed)).unwrap()
}

fn keys() -> Keys {
    Keys {
        root: key(b"pack --release test root"),
        publisher: key(b"pack --release test publisher"),
        builder: key(b"pack --release test builder"),
    }
}

fn key_json(id: &str, pk: &[u8]) -> Value {
    json!({"key_id": id, "alg": "ed25519", "public_key": b64_encode(pk),
           "fingerprint": format!("sha256:{}", hex(&sha256(pk)))})
}

const PUB_KEY_ID: &str = "fixture-prerelease-publisher";
const BLD_KEY_ID: &str = "fixture-prerelease-builder";

/// The `fixture`-class copy of the committed pre-release policy: every key entry swapped for an in-memory key and
/// `policy_class` set to `fixture` (F83). Publishers, kinds, classes, builders, repositories, freshness and
/// anti-rollback are the real file's.
fn fixture_policy(k: &Keys) -> TrustPolicy {
    let mut c = real_policy_value();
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
    TrustPolicy::from_json(&serde_json::to_vec(&c).unwrap()).unwrap()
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

/// `nvx-sign.py sign` over the request and the unsigned `.nvx`, the release statement signed by `publisher`.
fn sign(request: &Value, unsigned: &[u8], publisher: &Ed25519KeyPair, k: &Keys) -> Vec<u8> {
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
        &envelope(RELEASE_STATEMENT_TYPE, &rel, PUB_KEY_ID, publisher),
    ));
    out.extend(tar_entry(
        "signatures/001.dsse.json",
        &envelope(PROVENANCE_TYPE, &prov, BLD_KEY_ID, &k.builder),
    ));
    out.extend([0u8; 1024]);
    out
}

/// Production admission as the node's agent stages a plugin: node authority, the interim node ceilings, the installed
/// host's ABI basis, trusted time inside the policy's window.
fn verdict(
    blob: &[u8],
    m: &ArtifactManifest,
    trust: &TrustPolicy,
) -> Result<nv_stx_package::Verified, VerifyError> {
    let pf = crate::declared_platform(m);
    let ceilings = Ceilings::interim_node().unwrap();
    let p = VerificationPolicy {
        mode: AdmissionMode::Production,
        trust: Some(trust),
        platform: &pf,
        abi_basis: AbiBasis::InstalledHost,
        staging_budget_bytes: u64::MAX,
        expected_digest: None,
        now_unix_s: Some(now()),
        install_authority: InstallAuthority::Node,
        ceilings: Some(&ceilings),
    };
    verify_slice(blob, &p)
}

fn code(r: Result<nv_stx_package::Verified, VerifyError>) -> DepCode {
    r.expect_err("a refusal")
        .rejection()
        .expect("a verdict, not NO DATA")
        .code
}

fn request(r: &Release) -> Value {
    serde_json::from_slice(&r.unsigned.request).unwrap()
}

/// ALLOW: the produced CP-001 release, signed as `nvx-sign.py` signs with the policy's (fixture-copy) keys, is admitted
/// in production under node authority, signature and provenance verified, V8-V12 passing at step 8. Its manifest is
/// a release (development_only false, kind plugin, class processing-worker), and its publisher, builder and source
/// repository are the policy's. PRESERVE pairing: the same bytes under the real pre-release policy are refused at
/// step 10 (the in-memory key is not the policy's), so the admission rests on the signature.
#[test]
fn a_released_plugin_signed_with_the_policy_keys_is_admitted() {
    let k = keys();
    let policy = fixture_policy(&k);
    let bin = elf();
    let rel = produce(&bin, &release_record(&bin, |_| {}), &policy).unwrap();
    assert_eq!(rel.file_name, "nv-stx-cp-001-notifications_0.1.0_arm64.nvx");
    let m = &rel.manifest;
    assert!(!m.development_only);
    assert_eq!(
        serde_json::to_value(m.artifact_kind).unwrap(),
        json!("plugin")
    );
    assert_eq!(
        serde_json::to_value(m.execution_class).unwrap(),
        json!("processing-worker")
    );
    assert_eq!(m.publisher.id, "nv-stx-prerelease");
    assert_eq!(m.release_id, format!("{CP001}-0.1.0-{}", &REV[..12]));
    let req = request(&rel);
    assert_eq!(req["schema"], "nv-stx.signing-request.v1");
    assert_eq!(req["artifact"], rel.file_name.as_str());
    assert_eq!(
        req["artifact_digest"].as_str(),
        Some(rel.unsigned.artifact_digest.as_str())
    );
    let prov: Value =
        serde_json::from_slice(&b64_decode(req["provenance"].as_str().unwrap()).unwrap()).unwrap();
    let ext = &prov["predicate"]["buildDefinition"]["externalParameters"];
    assert_eq!(ext["source_repository"], "github.com/rob-linton/nv-stx");
    assert_eq!(ext["source_revision"], REV);
    assert_eq!(
        prov["predicate"]["runDetails"]["builder"]["id"],
        "nv-stx-prerelease-fleet-signer"
    );
    let signed = sign(&req, &rel.unsigned.nvx, &k.publisher, &k);
    let v = verdict(&signed, &rel.manifest, &policy).unwrap_or_else(|e| panic!("refused: {e:?}"));
    assert_eq!(v.artifact_digest_text(), rel.unsigned.artifact_digest);
    assert_eq!(v.signature_status, SignatureStatus::Verified);
    assert_eq!(v.provenance_status, ProvenanceStatus::Verified);
    assert_eq!(v.builder.as_deref(), Some("nv-stx-prerelease-fleet-signer"));
    assert_eq!(v.signers[0].publisher_id, "nv-stx-prerelease");
    assert!(!v.manifest.development_only);
    // the extension is pack's own derivation from the author manifest, unchanged by the release form
    let dev = assemble_plugin(
        &DistInputs {
            artifact: CP001,
            binary: &bin,
            build_record: &release_record(&bin, |_| {}),
            sbom: SBOM,
            unsafe_inventory: INV,
        },
        &checked(),
        "1",
        &release_opts(),
    )
    .unwrap();
    assert_eq!(v.manifest.extension, dev.manifest.extension);
    assert_eq!(v.manifest.privileges, dev.manifest.privileges);
    // PRESERVE: the real pre-release policy does not list the in-memory key
    assert_eq!(
        code(verdict(&signed, &rel.manifest, &real_policy())),
        DepCode::SignerNotTrusted
    );
}

/// DENY: the unsigned release is refused in production (`DEP_SIGNATURE_REQUIRED`, step 10), and one whose release
/// statement a key other than the policy's signed, under the policy's key ID, is refused (`DEP_SIGNER_NOT_TRUSTED`,
/// step 10), the `--throwaway-publisher` negative.
#[test]
fn the_unsigned_release_and_a_wrong_publisher_key_are_refused() {
    let k = keys();
    let policy = fixture_policy(&k);
    let bin = elf();
    let rel = produce(&bin, &release_record(&bin, |_| {}), &policy).unwrap();
    let c = code(verdict(&rel.unsigned.nvx, &rel.manifest, &policy));
    assert_eq!((c, c.step()), (DepCode::SignatureRequired, 10));
    let wrong = key(b"pack --release test, not the policy's publisher");
    let signed = sign(&request(&rel), &rel.unsigned.nvx, &wrong, &k);
    let c = code(verdict(&signed, &rel.manifest, &policy));
    assert_eq!((c, c.step()), (DepCode::SignerNotTrusted, 10));
}

/// One refused record: a label, the edit and the text the refusal names.
type Case = (&'static str, fn(&mut Value), &'static str);

/// DENY: the release form refuses every dist output that is not a clean, non-development card release build of
/// exactly this project binding its SBOM and inventory. PRESERVE: the unedited record packs.
#[test]
fn a_development_or_unbound_build_is_never_released() {
    let policy = real_policy();
    let bin = elf();
    assert!(produce(&bin, &release_record(&bin, |_| {}), &policy).is_ok());
    let cases: [Case; 9] = [
        ("dev profile", |r| r["profile"] = json!("dev"), "profile"),
        ("dirty", |r| r["source"]["dirty"] = json!(true), "dirty"),
        (
            "failpoint",
            |r| r["features"] = json!(["failpoints"]),
            "development_only",
        ),
        (
            "another package",
            |r| r["package"] = json!("other"),
            "the project is",
        ),
        (
            "another version",
            |r| r["version"] = json!("0.2.0"),
            "the project is",
        ),
        (
            "not card",
            |r| r["artifact_class"] = json!("tool"),
            "artifact_class",
        ),
        (
            "x86_64",
            |r| r["target"] = json!("x86_64-unknown-linux-gnu"),
            "target",
        ),
        (
            "sbom unbound",
            |r| r["sbom"]["sha256"] = json!("66".repeat(32)),
            "sbom.sha256",
        ),
        (
            "inventory unbound",
            |r| r["unsafe_inventory"]["sha256"] = json!("77".repeat(32)),
            "unsafe_inventory.sha256",
        ),
    ];
    for (label, edit, want) in cases {
        let e = produce(&bin, &release_record(&bin, edit), &policy)
            .err()
            .unwrap_or_else(|| panic!("{label}: released"));
        assert_eq!(e.kind, ErrorKind::ValidationFailed, "{label}: {e}");
        assert!(e.to_string().contains(want), "{label}: {e}");
    }
}

/// The flags: `--release` needs `--dist`, `--trust-policy`, `--out`, `--security-version` and `--license`, refuses the
/// build-only flags and `--build-only`; `--dist` and `--trust-policy` belong to it. PRESERVE: the full release form
/// parses.
#[test]
fn release_flags_parse_and_refuse() {
    let v = |s: &[&str]| s.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
    let base = [
        "--dir",
        "/p",
        "--target",
        crate::build::PLUGIN_TARGET,
        "--kernel-min",
        "6.8",
        "--memory-bytes",
        "1",
        "--cpu-milli",
        "2",
    ];
    let rel = [
        "--release",
        "--dist",
        "/d",
        "--trust-policy",
        "/t.json",
        "--out",
        "/o",
        "--security-version",
        "1",
        "--license",
        "LicenseRef-x",
    ];
    let (b, o) = parse_pack(&v(&[&base[..], &rel[..]].concat())).unwrap();
    assert!(!b.build_only);
    assert_eq!(
        o.unwrap().release,
        Some(ReleaseOpts {
            trust_policy: "/t.json".into(),
            dist: "/d".into()
        })
    );
    for drop in [
        "--dist",
        "--trust-policy",
        "--out",
        "--security-version",
        "--license",
    ] {
        let at = rel.iter().position(|a| *a == drop).unwrap();
        let mut r = rel.to_vec();
        r.drain(at..at + 2);
        let e = parse_pack(&v(&[&base[..], &r[..]].concat())).unwrap_err();
        assert!(
            e.contains(&format!("--release needs {drop}")),
            "{drop}: {e}"
        );
    }
    let e = parse_pack(&v(&[&base[..], &rel[..], &["-j", "2"]].concat())).unwrap_err();
    assert!(e.contains("runs no build"), "{e}");
    let e = parse_pack(&v(&[&base[..], &rel[..], &["--build-only"]].concat())).unwrap_err();
    assert!(e.contains("--build-only writes no package"), "{e}");
    let e = parse_pack(&v(&[&base[..], &["--dist", "/d"]].concat())).unwrap_err();
    assert!(e.contains("--dist belongs to the --release form"), "{e}");
    let e = parse_pack(&v(&[&base[..], &["--trust-policy", "/t"]].concat())).unwrap_err();
    assert!(
        e.contains("--trust-policy belongs to the --release form"),
        "{e}"
    );
}

/// The signer fixture `tools/signing/test_nvx_sign.py` signs and verifies is exactly what this producer writes for
/// CP-001 under the committed pre-release policy, byte for byte, so the Python side tests the real request and `.nvx`,
/// not a hand-made one. Regenerate after a deliberate change with `NV_STX_REGEN_PLUGIN_SIGNER_FIXTURE=1` (an
/// `NV_STX_*` name, so remote-cargo passes it) and fetch the two files back.
#[test]
fn the_committed_signer_fixture_is_this_producers_output() {
    let bin = elf();
    let rel = produce(&bin, &release_record(&bin, |_| {}), &real_policy()).unwrap();
    let dir = tree(FIXTURE_DIR);
    let files = [
        (rel.file_name.as_str(), &rel.unsigned.nvx),
        ("signing-request.json", &rel.unsigned.request),
    ];
    if std::env::var_os("NV_STX_REGEN_PLUGIN_SIGNER_FIXTURE").is_some() {
        std::fs::create_dir_all(&dir).unwrap();
        for (n, b) in files {
            std::fs::write(dir.join(n), b).unwrap();
        }
    }
    for (n, b) in files {
        let got = std::fs::read(dir.join(n))
            .unwrap_or_else(|e| panic!("{FIXTURE_DIR}/{n}: {e} (regenerate: see this test's doc)"));
        assert!(
            got == *b,
            "{FIXTURE_DIR}/{n} is not this producer's output (regenerate: see this test's doc)"
        );
    }
}
