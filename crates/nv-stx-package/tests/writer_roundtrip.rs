//! Writer round trip (development and signed production), ECDSA P-256, streaming with tiny reads, and no panic on
//! hostile bytes (WP-M0-08 task 2, Rust part).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair};
use nv_stx_package::dsse::{
    PROVENANCE_TYPE, RELEASE_STATEMENT_TYPE, b64_encode, pae, verify_signature,
};
use nv_stx_package::manifest::FileMode;
use nv_stx_package::trust::{SigAlg, TrustKeyRef};
use nv_stx_package::{
    AdmissionMode, ArtifactDigest, ArtifactManifest, ArtifactWriter, BUILD_TYPE_NATIVE_CMAKE,
    BUILD_TYPE_XTASK_DIST, DepCode, DiscardSink, InstallAuthority, PlatformFacts, ProvenanceStatus,
    SignatureStatus, TrustPolicy, VerificationPolicy, WriterFile, sha256, verify_slice,
    verify_stream,
};
use serde_json::{Value, json};
use std::io::Read;
use std::num::NonZeroU64;

const NOW: u64 = 1_793_491_200;
const REV: &str = "0123456789abcdef0123456789abcdef01234567";
const RUSTC: &str = "rustc 1.98.1 (48a229cea 2026-09-01)";
const REPO: &str = "https://nv-stx.invalid/test/source.git";

fn elf(machine: u16) -> Vec<u8> {
    let mut h = vec![0u8; 64];
    h[..4].copy_from_slice(b"\x7fELF");
    h[4] = 2;
    h[5] = 1;
    h[6] = 1;
    h[16..18].copy_from_slice(&2u16.to_le_bytes());
    h[18..20].copy_from_slice(&machine.to_le_bytes());
    h.extend_from_slice(b"writer test entrypoint\n");
    h
}

fn record(bin: &[u8], dirty: bool) -> Vec<u8> {
    serde_json::to_vec(&record_value(bin, dirty)).unwrap()
}

fn record_value(bin: &[u8], dirty: bool) -> Value {
    json!({
        "schema": "nv-stx.workspace.build-record.v1", "artifact": "tool", "package": "tool", "version": "0.3.0",
        "artifact_class": "card", "profile": "release", "target": "aarch64-unknown-linux-gnu", "cpu_baseline": "neon",
        "features": [], "source": {"revision": REV, "dirty": dirty, "tree_sha256": "11".repeat(32)},
        "lockfile_sha256": "22".repeat(32), "dependency_closure_sha256": "33".repeat(32),
        "toolchain": {"rustc": RUSTC, "cargo": "cargo 1.98.1", "host": "aarch64-unknown-linux-gnu", "linker": "cc"},
        "builder": {"image": "test", "network": "offline", "kind": "native-aarch64"}, "native_sdk": null,
        "binary": {"sha256": nv_stx_package::digest::hex(&sha256(bin)), "size_bytes": bin.len(), "build_id": "44".repeat(20),
                   "elf_machine": "AArch64", "glibc_max": "GLIBC_2.34", "needed": ["libc.so.6"]},
        "debug": {"path": format!(".build-id/44/{}.debug", "44".repeat(19)), "sha256": "55".repeat(32)},
        "sbom": {"sha256": "66".repeat(32)}, "unsafe_inventory": {"sha256": "77".repeat(32)}, "checks": {"elf": "pass"}
    })
}

type Mutation = fn(&mut Value);

#[test]
fn build_records_must_conform_to_seam01_schema() {
    // PRESERVE: a conforming record binds (the other tests); DENY: each schema violation is refused at step 4, as the
    // reference refuses it (found by the F24 cross-check: the record schema, not just its top-level field set)
    let bin = elf(183);
    let pf = platform();
    let bad: [(&str, Mutation); 6] = [
        ("debug.path", |v| v["debug"]["path"] = json!("x.debug")),
        ("build_id", |v| {
            v["binary"]["build_id"] = json!("ABCDEF0123")
        }),
        ("network", |v| v["builder"]["network"] = json!("online")),
        ("extra field", |v| v["source"]["extra"] = json!(1)),
        ("check value", |v| v["checks"]["elf"] = json!("skipped")),
        ("sha256", |v| v["sbom"]["sha256"] = json!("00")),
    ];
    for (what, f) in bad {
        let mut v = record_value(&bin, false);
        f(&mut v);
        let a = build(&bin, &serde_json::to_vec(&v).unwrap(), false, |_| vec![]);
        assert_eq!(
            code(verify_slice(&a.bytes, &dev(&pf, a.digest))),
            DepCode::ArtifactDigestMismatch,
            "{what}"
        );
    }
    let ok = build(&bin, &record(&bin, false), false, |_| vec![]);
    assert!(verify_slice(&ok.bytes, &dev(&pf, ok.digest)).is_ok());
}

fn template(development_only: bool) -> ArtifactManifest {
    serde_json::from_value(json!({
        "schema": "nv-stx.artifact.v1", "artifact_kind": "core", "name": "writer-test", "version": "0.3.0",
        "release_id": "writer-test-0.3.0", "publisher": {"id": "test-publisher", "display": "writer test"},
        "execution_class": "core",
        "target": {"triple": "aarch64-unknown-linux-gnu", "cpu_features": ["neon"], "glibc_max": "2.35", "kernel_min": "5.15",
                   "os": [], "bsp": [], "cards": []},
        "abi": {}, "entrypoints": [{"name": "tool", "path": "bin/tool", "kind": "tool"}],
        "files": [], "dependencies": [], "privileges": {},
        "resources": {"memory_bytes": 1, "memlock_bytes": 0, "cpu_milli": 1, "hugepages_2m": 0, "disk_bytes": 0},
        "config": {"descriptor_path": "share/config.json", "schema_sha256": nv_stx_package::digest::hex(&sha256(b"{}"))},
        "build": {"source_revision": REV, "source_tree_sha256": "11".repeat(32), "lockfile_sha256": "22".repeat(32),
                  "toolchain_rustc": RUSTC, "records": [{"entrypoint": "tool", "path": "share/build-record.json"}]},
        "sbom": {"path": "share/sbom.json", "format": "cyclonedx-json"},
        "license": {"spdx": "LicenseRef-test", "redistribution": false},
        "development_only": development_only, "security_version": 1, "total_size_bytes": 0
    }))
    .unwrap()
}

struct Built {
    bytes: Vec<u8>,
    digest: ArtifactDigest,
}

fn build(
    bin: &[u8],
    rec: &[u8],
    dev_only: bool,
    envelopes: impl FnOnce(&ArtifactWriter<'_>) -> Vec<Vec<u8>>,
) -> Built {
    build_from(template(dev_only), bin, rec, envelopes)
}

fn build_from(
    template: ArtifactManifest,
    bin: &[u8],
    rec: &[u8],
    envelopes: impl FnOnce(&ArtifactWriter<'_>) -> Vec<Vec<u8>>,
) -> Built {
    let (bin, rec, sbom, cfg) = (
        bin.to_vec(),
        rec.to_vec(),
        b"{\"bomFormat\":\"CycloneDX\"}".to_vec(),
        b"{}".to_vec(),
    );
    let files = vec![
        WriterFile {
            path: "bin/tool".into(),
            mode: FileMode::Executable,
            source: &bin,
        },
        WriterFile {
            path: "share/build-record.json".into(),
            mode: FileMode::ReadOnly,
            source: &rec,
        },
        WriterFile {
            path: "share/sbom.json".into(),
            mode: FileMode::ReadOnly,
            source: &sbom,
        },
        WriterFile {
            path: "share/config.json".into(),
            mode: FileMode::ReadOnly,
            source: &cfg,
        },
    ];
    let w = ArtifactWriter::new(template, files).unwrap();
    let envs = envelopes(&w);
    let mut out = Vec::new();
    w.write_to(&mut out, &envs).unwrap();
    Built {
        bytes: out,
        digest: w.artifact_digest(),
    }
}

fn platform() -> PlatformFacts {
    PlatformFacts {
        triple: "aarch64-unknown-linux-gnu".into(),
        cpu_features: vec!["neon".into()],
        glibc: "2.39".into(),
        kernel: "6.8".into(),
        os: "ubuntu-24.04".into(),
        bsp: "BF-BSP-4.16.0".into(),
        doca: None,
        card: "bf3-b3220".into(),
        ..PlatformFacts::default()
    }
}

fn dev(pf: &PlatformFacts, expected: ArtifactDigest) -> VerificationPolicy<'_> {
    VerificationPolicy {
        mode: AdmissionMode::Development {
            epoch: NonZeroU64::new(3).unwrap(),
        },
        trust: None,
        platform: pf,
        abi_basis: nv_stx_package::AbiBasis::InstalledHost,
        staging_budget_bytes: 1 << 31,
        expected_digest: Some(expected),
        now_unix_s: None,
        // a core artifact: step 8's extension checks never run, so no ceiling source is needed
        install_authority: InstallAuthority::Node,
        ceilings: None,
    }
}

struct Keys {
    publisher: Ed25519KeyPair,
    builder: Ed25519KeyPair,
}

fn keys() -> Keys {
    Keys {
        publisher: Ed25519KeyPair::from_seed_unchecked(&sha256(b"writer test publisher")).unwrap(),
        builder: Ed25519KeyPair::from_seed_unchecked(&sha256(b"writer test builder")).unwrap(),
    }
}

fn key_json(id: &str, pk: &[u8], alg: &str) -> Value {
    json!({"key_id": id, "alg": alg, "public_key": b64_encode(pk), "fingerprint": format!("sha256:{}", nv_stx_package::digest::hex(&sha256(pk)))})
}

fn policy(k: &Keys, class: &str) -> TrustPolicy {
    policy_for(k, class, &["core"], &["core"])
}

fn policy_for(k: &Keys, class: &str, kinds: &[&str], classes: &[&str]) -> TrustPolicy {
    let p = json!({
        "schema": "nv-stx.trust-policy.v1", "policy_class": class, "generation": 7, "roots": [],
        "publishers": [{"publisher_id": "test-publisher", "keys": [key_json("fixture-test-publisher", k.publisher.public_key().as_ref(), "ed25519")],
                        "allowed_kinds": kinds, "allowed_classes": classes}],
        "builders": [{"builder_id": "test-builder", "keys": [key_json("fixture-test-builder", k.builder.public_key().as_ref(), "ed25519")],
                      "allowed_source_repos": [REPO]}],
        "freshness": {"sequence": 4, "issued_at_s": NOW - 60, "expires_at_s": NOW + 86_400, "revoked_digests": [], "revoked_keys": [],
                      "min_security_version": {}},
        "freshness_max_age_s": 86_400, "anti_rollback": {}
    });
    TrustPolicy::from_json(&serde_json::to_vec(&p).unwrap()).unwrap()
}

fn envelope(t: &str, body: &[u8], id: &str, kp: &Ed25519KeyPair) -> Vec<u8> {
    serde_json::to_vec(&json!({"payloadType": t, "payload": b64_encode(body),
                               "signatures": [{"keyid": id, "sig": b64_encode(kp.sign(&pae(t, body)).as_ref())}]}))
    .unwrap()
}

fn signed(k: &Keys) -> impl FnOnce(&ArtifactWriter<'_>) -> Vec<Vec<u8>> + '_ {
    signed_as(k, BUILD_TYPE_XTASK_DIST)
}

/// [`signed`] with the provenance statement's `buildType` set to `build_type`.
fn signed_as<'k>(
    k: &'k Keys,
    build_type: &'static str,
) -> impl FnOnce(&ArtifactWriter<'_>) -> Vec<Vec<u8>> + 'k {
    move |w| {
        let rel = w.release_statement_payload().unwrap();
        let prov = serde_json::to_vec(&json!({
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [{"name": "writer-test", "digest": {"sha256": nv_stx_package::digest::hex(w.artifact_digest().as_bytes())}}],
            "predicateType": "https://slsa.dev/provenance/v1",
            "predicate": {"buildDefinition": {"buildType": build_type,
                                              "externalParameters": {"source_repository": REPO, "source_revision": REV}},
                          "runDetails": {"builder": {"id": "test-builder"}}}
        }))
        .unwrap();
        vec![
            envelope(
                RELEASE_STATEMENT_TYPE,
                &rel,
                "fixture-test-publisher",
                &k.publisher,
            ),
            envelope(PROVENANCE_TYPE, &prov, "fixture-test-builder", &k.builder),
        ]
    }
}

fn prod<'a>(
    pf: &'a PlatformFacts,
    t: &'a TrustPolicy,
    expected: ArtifactDigest,
) -> VerificationPolicy<'a> {
    VerificationPolicy {
        mode: AdmissionMode::Production,
        trust: Some(t),
        platform: pf,
        abi_basis: nv_stx_package::AbiBasis::InstalledHost,
        staging_budget_bytes: 1 << 31,
        expected_digest: Some(expected),
        now_unix_s: Some(NOW),
        // a core artifact: step 8's extension checks never run, so no ceiling source is needed
        install_authority: InstallAuthority::Node,
        ceilings: None,
    }
}

fn code(r: Result<nv_stx_package::Verified, nv_stx_package::VerifyError>) -> DepCode {
    r.err()
        .and_then(|e| e.rejection().map(|r| r.code))
        .expect("a rejection")
}

#[test]
fn unsigned_development_round_trip() {
    let bin = elf(183);
    let a = build(&bin, &record(&bin, false), false, |_| vec![]);
    if let Ok(out) = std::env::var("NVX_SAMPLE_OUT") {
        // F24 cross-check: the independent reference verifies what this writer produced (see the evidence file)
        std::fs::write(out, &a.bytes).unwrap();
    }
    let pf = platform();
    let v = verify_slice(&a.bytes, &dev(&pf, a.digest)).unwrap();
    assert_eq!(v.artifact_digest, a.digest);
    assert_eq!(
        (v.signature_status, v.provenance_status),
        (
            SignatureStatus::NotRequiredDevelopment,
            ProvenanceStatus::Unverified
        )
    );
    assert_eq!(v.manifest.files.len(), 4);
    assert!(v.platform_match.contains(&"elf_machine"));
    // paired negative: the same artifact under a reservation for another digest
    assert_eq!(
        code(verify_slice(
            &a.bytes,
            &dev(&pf, ArtifactDigest(sha256(b"other")))
        )),
        DepCode::ArtifactDigestMismatch
    );
    // and in production it needs a signature
    let k = keys();
    let t = policy(&k, "fixture");
    assert_eq!(
        code(verify_slice(&a.bytes, &prod(&pf, &t, a.digest))),
        DepCode::SignatureRequired
    );
}

/// SEAM-19 0.16 §3.28.2 (CT-DEP-71, INV-DEP-58): the node's facts must be consistent or step 5 refuses (fail closed),
/// and a card artifact installs on a BlueField node but not on a consistent generic node of the same triple.
#[test]
fn ct_dep_71_node_facts_fail_closed_and_profile_match() {
    use nv_stx_package::DeploymentProfile::{Bluefield, GenericHost};
    let bin = elf(183);
    let a = build(&bin, &record(&bin, false), false, |_| vec![]);
    let refusal = |pf: &PlatformFacts| {
        let e = verify_slice(&a.bytes, &dev(pf, a.digest)).expect_err("refused");
        let r = e.rejection().expect("a verdict");
        (r.code, r.step(), r.detail.clone())
    };
    // PRESERVE: the BlueField node of the card artifact's own triple
    let card = platform();
    let v = verify_slice(&a.bytes, &dev(&card, a.digest)).unwrap();
    assert!(v.platform_match.contains(&"deployment_profile") && v.platform_match.contains(&"card"));
    assert!(!v.platform_match.contains(&"host_class"));
    // DENY: a consistent generic-aarch64 node refuses the card artifact (the profile match)
    let generic = PlatformFacts {
        deployment_profile: GenericHost,
        host_class: Some("generic-aarch64-nvme".into()),
        card: String::new(),
        bsp: String::new(),
        ..platform()
    };
    let (c, step, detail) = refusal(&generic);
    assert_eq!((c, step), (DepCode::TargetMismatch, 5));
    assert!(detail.contains("does not match the node"), "{detail}");
    // DENY: every inconsistent shape is refused before the profile is compared
    let inconsistent = [
        (
            "bluefield with a host class",
            PlatformFacts {
                host_class: Some("generic-aarch64-nvme".into()),
                ..platform()
            },
        ),
        (
            "bluefield without a card",
            PlatformFacts {
                card: String::new(),
                ..platform()
            },
        ),
        (
            "generic with a card",
            PlatformFacts {
                card: "bf3-b3220".into(),
                ..generic.clone()
            },
        ),
        (
            "generic without a host class",
            PlatformFacts {
                host_class: None,
                ..generic.clone()
            },
        ),
        (
            "generic host class of the other arch",
            PlatformFacts {
                host_class: Some("generic-x86_64-nvme".into()),
                ..generic.clone()
            },
        ),
        (
            "generic unknown host class",
            PlatformFacts {
                host_class: Some("generic-riscv-nvme".into()),
                ..generic.clone()
            },
        ),
    ];
    for (what, pf) in inconsistent {
        let (c, step, detail) = refusal(&pf);
        assert_eq!((c, step), (DepCode::TargetMismatch, 5), "{what}");
        assert!(detail.contains("inconsistent"), "{what}: {detail}");
    }
    assert_eq!(card.deployment_profile, Bluefield);
}

/// SEAM-19 0.16 §3.28.2 (nv-stx's request): a build record's `deployment_profile` binds to the manifest's at step 4.
#[test]
fn build_record_profile_binds_to_the_manifest() {
    let bin = elf(183);
    let pf = platform();
    // PRESERVE: an explicit bluefield record under a manifest with no profile (absent = bluefield on both sides)
    let mut v = record_value(&bin, false);
    v["deployment_profile"] = json!("bluefield");
    let a = build(&bin, &serde_json::to_vec(&v).unwrap(), false, |_| vec![]);
    assert!(verify_slice(&a.bytes, &dev(&pf, a.digest)).is_ok());
    // DENY: a generic-host record under the bluefield manifest
    v["deployment_profile"] = json!("generic-host");
    let a = build(&bin, &serde_json::to_vec(&v).unwrap(), false, |_| vec![]);
    assert_eq!(
        code(verify_slice(&a.bytes, &dev(&pf, a.digest))),
        DepCode::ArtifactDigestMismatch
    );
}

#[test]
fn signed_production_round_trip_and_denials() {
    let k = keys();
    let bin = elf(183);
    let a = build(&bin, &record(&bin, false), false, signed(&k));
    let pf = platform();
    let t = policy(&k, "fixture");
    let v = verify_slice(&a.bytes, &prod(&pf, &t, a.digest)).unwrap();
    assert_eq!(
        (v.signature_status, v.provenance_status),
        (SignatureStatus::Verified, ProvenanceStatus::Verified)
    );
    assert_eq!(v.signers.len(), 1);
    assert_eq!(
        (
            v.builder.as_deref(),
            v.trust_generation,
            v.trust_timestamp_sequence
        ),
        (Some("test-builder"), 7, Some(4))
    );
    // DENY: a fixture- key under a pre-release policy is refused at policy load (F83)
    let pre = serde_json::to_vec(&json!({
        "schema": "nv-stx.trust-policy.v1", "policy_class": "pre-release", "generation": 1, "roots": [],
        "publishers": [{"publisher_id": "test-publisher", "keys": [key_json("fixture-test-publisher", k.publisher.public_key().as_ref(), "ed25519")],
                        "allowed_kinds": ["core"], "allowed_classes": ["core"]}],
        "builders": [], "freshness": {"sequence": 1, "issued_at_s": NOW, "expires_at_s": NOW + 1, "revoked_digests": [],
                                      "revoked_keys": [], "min_security_version": {}},
        "freshness_max_age_s": 60, "anti_rollback": {}
    }))
    .unwrap();
    assert!(TrustPolicy::from_json(&pre).is_err());
    // DENY: no trusted time in production
    let mut no_time = prod(&pf, &t, a.digest);
    no_time.now_unix_s = None;
    assert_eq!(
        code(verify_slice(&a.bytes, &no_time)),
        DepCode::RevocationStale
    );
    // DENY: development_only in production; PRESERVE: the same artifact in development
    let d = build(&bin, &record(&bin, false), true, signed(&k));
    assert_eq!(
        code(verify_slice(&d.bytes, &prod(&pf, &t, d.digest))),
        DepCode::DevOnlyArtifact
    );
    assert!(verify_slice(&d.bytes, &dev(&pf, d.digest)).is_ok());
    // DENY: dirty build record in production; PRESERVE in development
    let dirty = build(&bin, &record(&bin, true), false, signed(&k));
    assert_eq!(
        code(verify_slice(&dirty.bytes, &prod(&pf, &t, dirty.digest))),
        DepCode::ProvenanceInvalid
    );
    assert!(verify_slice(&dirty.bytes, &dev(&pf, dirty.digest)).is_ok());
    // DENY: an x86-64 entrypoint
    let x86 = elf(62);
    let bad = build(&x86, &record(&x86, false), false, |_| vec![]);
    assert_eq!(
        code(verify_slice(&bad.bytes, &dev(&pf, bad.digest))),
        DepCode::TargetMismatch
    );
}

#[test]
fn writer_refuses_what_its_verifier_would_refuse() {
    let bin = elf(183);
    let (rec, sbom, cfg) = (record(&bin, false), b"{}".to_vec(), b"{}".to_vec());
    let files = |mode: FileMode,
                 rec: &Vec<u8>|
     -> Result<ArtifactWriter<'static>, nv_stx_package::WriteError> {
        let leak = |v: Vec<u8>| -> &'static Vec<u8> { Box::leak(Box::new(v)) };
        ArtifactWriter::new(
            template(false),
            vec![
                WriterFile {
                    path: "bin/tool".into(),
                    mode,
                    source: leak(bin.clone()),
                },
                WriterFile {
                    path: "share/build-record.json".into(),
                    mode: FileMode::ReadOnly,
                    source: leak(rec.clone()),
                },
                WriterFile {
                    path: "share/sbom.json".into(),
                    mode: FileMode::ReadOnly,
                    source: leak(sbom.clone()),
                },
                WriterFile {
                    path: "share/config.json".into(),
                    mode: FileMode::ReadOnly,
                    source: leak(cfg.clone()),
                },
            ],
        )
    };
    // PRESERVE: the valid set is accepted
    assert!(files(FileMode::Executable, &rec).is_ok());
    // DENY: an entrypoint that is not 0555 (step 3 cross-reference)
    assert!(matches!(
        files(FileMode::ReadOnly, &rec),
        Err(nv_stx_package::WriteError::Invalid(_))
    ));
    // DENY: a build record larger than 64 KiB (container spec §5)
    let mut big = record_value(&bin, false);
    big["builder"]["image"] = json!("x".repeat(64 << 10));
    let big = serde_json::to_vec(&big).unwrap();
    assert!(matches!(
        files(FileMode::Executable, &big),
        Err(nv_stx_package::WriteError::Invalid(_))
    ));
}

#[test]
fn ecdsa_p256_der_signatures() {
    let rng = SystemRandom::new();
    let kp = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap();
    let pk = kp.public_key().as_ref().to_vec();
    assert_eq!((pk.len(), pk[0]), (65, 0x04));
    let key = TrustKeyRef {
        key_id: "release-p256".into(),
        alg: SigAlg::EcdsaP256Sha256,
        fingerprint: sha256(&pk),
        public_key: pk,
    };
    let msg = pae(RELEASE_STATEMENT_TYPE, b"{\"x\":1}");
    let sig = kp.sign(&rng, &msg).unwrap();
    assert_eq!(sig.as_ref()[0], 0x30, "ASN.1 DER SEQUENCE");
    assert_eq!(verify_signature(&key, &msg, sig.as_ref()), Some(true));
    let mut bad = sig.as_ref().to_vec();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert_eq!(verify_signature(&key, &msg, &bad), Some(false));
    assert_eq!(
        verify_signature(&key, b"other message", sig.as_ref()),
        Some(false)
    );
    let ml = TrustKeyRef {
        key_id: "ml".into(),
        alg: SigAlg::MlDsa65,
        public_key: vec![0; 1952],
        fingerprint: [0; 32],
    };
    assert_eq!(
        verify_signature(&ml, &msg, sig.as_ref()),
        None,
        "ML-DSA-65 is never admitted in this version"
    );
}

struct Trickle<'a>(&'a [u8], usize);

impl Read for Trickle<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.1.min(buf.len()).min(self.0.len());
        buf[..n].copy_from_slice(&self.0[..n]);
        self.0 = &self.0[n..];
        Ok(n)
    }
}

#[test]
fn streaming_is_independent_of_read_sizes() {
    let k = keys();
    let bin = elf(183);
    let a = build(&bin, &record(&bin, false), false, signed(&k));
    let pf = platform();
    let t = policy(&k, "fixture");
    for chunk in [1usize, 7, 512, 1 << 20] {
        let v = verify_stream(
            Trickle(&a.bytes, chunk),
            &prod(&pf, &t, a.digest),
            &mut DiscardSink,
        )
        .unwrap();
        assert_eq!(v.artifact_digest, a.digest, "chunk {chunk}");
    }
    // the zstd fixture case streams too
    let fx = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../schemas/formats/fixtures/artifact/valid-unsigned-development.nvx"
    ))
    .unwrap();
    let mut pf2 = platform();
    pf2.cpu_features = vec![
        "aes".into(),
        "crc".into(),
        "lse".into(),
        "neon".into(),
        "sha2".into(),
    ];
    pf2.installed_abis
        .insert("mgmt_api".into(), vec!["1.0".into()]); // as in platform-fixture.json
    let mut p = dev(&pf2, ArtifactDigest([0; 32]));
    p.expected_digest = None;
    let whole = verify_slice(&fx, &p).unwrap().artifact_digest;
    assert_eq!(
        verify_stream(Trickle(&fx, 1), &p, &mut DiscardSink)
            .unwrap()
            .artifact_digest,
        whole
    );
}

#[test]
fn hostile_bytes_never_panic() {
    let dir = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../schemas/formats/fixtures/artifact"
    );
    let pf = platform();
    let p = VerificationPolicy {
        expected_digest: None,
        ..dev(&pf, ArtifactDigest([0; 32]))
    };
    let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let mut tried = 0usize;
    for name in [
        "valid-unsigned-development",
        "valid-signed-fixture",
        "zstd-expansion-bomb",
        "dev-only-production",
    ] {
        let blob = std::fs::read(format!("{dir}/{name}.nvx")).unwrap();
        for _ in 0..500 {
            let mut m = blob.clone();
            match next() % 4 {
                0 => m.truncate(usize::try_from(next()).unwrap() % m.len()),
                1 => {
                    for _ in 0..(1 + next() % 8) {
                        let i = usize::try_from(next()).unwrap() % m.len();
                        m[i] = u8::try_from(next() & 0xff).unwrap();
                    }
                }
                2 => {
                    let i = usize::try_from(next()).unwrap() % m.len();
                    m[i] ^= 0x80;
                }
                _ => {
                    let i = usize::try_from(next()).unwrap() % m.len();
                    m.splice(i..i, std::iter::repeat_n(0u8, 512));
                }
            }
            let _ = verify_slice(&m, &p); // must return, never panic
            tried += 1;
        }
    }
    assert_eq!(tried, 2000);
}

/// SEAM-19 owner ruling R37 (nv-stx3 with nv-stx, 16 November 2026), step 11: the native CMake build type is admitted
/// only for a `native-dependency`. ALLOW: a signed native-dependency (class data-service) whose provenance names it is
/// admitted in production; PRESERVE: the same artifact with the xtask-dist type. DENY: a core and a data-service
/// artifact carrying the native type, and a native-dependency carrying an unknown build type, are refused
/// `DEP_PROVENANCE_INVALID` (an extension artifact carrying it: xtask's `package-native-dep` tests, on a real
/// provider release).
#[test]
fn native_cmake_build_type_is_admitted_only_for_a_native_dependency() {
    let k = keys();
    let bin = elf(183);
    let rec = record(&bin, false);
    let pf = platform();
    let kinds = ["core", "data-service", "native-dependency"];
    let t = policy_for(&k, "fixture", &kinds, &["core", "data-service"]);
    let as_kind = |kind: &str, class: &str| {
        let mut v = serde_json::to_value(template(false)).unwrap();
        v["artifact_kind"] = json!(kind);
        v["execution_class"] = json!(class);
        serde_json::from_value::<ArtifactManifest>(v).unwrap()
    };
    let run = |kind: &str, class: &str, bt: &'static str| {
        let a = build_from(as_kind(kind, class), &bin, &rec, signed_as(&k, bt));
        verify_slice(&a.bytes, &prod(&pf, &t, a.digest))
    };
    for bt in [BUILD_TYPE_NATIVE_CMAKE, BUILD_TYPE_XTASK_DIST] {
        let v = run("native-dependency", "data-service", bt)
            .unwrap_or_else(|e| panic!("ALLOW {bt}: {e:?}"));
        assert_eq!(v.provenance_status, ProvenanceStatus::Verified, "{bt}");
        assert_eq!(v.builder.as_deref(), Some("test-builder"));
    }
    for (kind, class) in [("core", "core"), ("data-service", "data-service")] {
        let r = run(kind, class, BUILD_TYPE_NATIVE_CMAKE);
        let e = r.expect_err("DENY: the native type on another kind");
        let j = e.rejection().unwrap();
        assert_eq!(j.code, DepCode::ProvenanceInvalid, "{kind}");
        assert!(
            j.detail.contains("admitted only for a native-dependency"),
            "{kind}: {}",
            j.detail
        );
        // PRESERVE: the same kind with the xtask-dist type
        assert!(run(kind, class, BUILD_TYPE_XTASK_DIST).is_ok(), "{kind}");
    }
    assert_eq!(
        code(run(
            "native-dependency",
            "data-service",
            "https://nv-stx.invalid/build/other/v1"
        )),
        DepCode::ProvenanceInvalid
    );
}
