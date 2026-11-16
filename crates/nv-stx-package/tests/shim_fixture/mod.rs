//! S4.13 slice 2: a REAL `nvidia-shim` native-dependency `.nvx` (ArtifactWriter, fixture Ed25519 keys, a fixture trust
//! policy; the `writer_roundtrip.rs` pattern), its verification, the `0x8030` record the agent journals for it and its
//! layout as the helper installs it. Shared by this crate's `admitted_native.rs` test and CP-015's admission test
//! (`#[path]`), so the chain is built once. The shim bytes are arbitrary: nothing is ever loaded.
#![allow(dead_code)] // each including test uses part of it
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test support; SEAM-01 §3.11 allows these in tests

use std::num::NonZeroU64;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use nv_stx_config::admitted_native::{SHIM_LIBRARY, SHIM_NAME, VENDOR_PINS};
use nv_stx_config::staged_artifact::{
    Mode, ProvenanceCode, SignatureCode, StagedArtifactRecord, StagedState,
};
use nv_stx_package::dsse::{PROVENANCE_TYPE, RELEASE_STATEMENT_TYPE, b64_encode, pae};
use nv_stx_package::manifest::FileMode;
use nv_stx_package::{
    AdmissionMode, ArtifactManifest, ArtifactWriter, InstallAuthority, PlatformFacts,
    SignatureStatus, TrustPolicy, VerificationPolicy, Verified, WriterFile, sha256, verify_slice,
};
use nv_stx_types::id::{PackageUploadId, PrincipalId};
use serde_json::{Value, json};

pub(crate) const NOW: u64 = 1_793_491_200;
pub(crate) const REV: &str = "0123456789abcdef0123456789abcdef01234567";
pub(crate) const RUSTC: &str = "rustc 1.98.1 (48a229cea 2026-09-01)";
pub(crate) const REPO: &str = "https://nv-stx.invalid/test/source.git";
pub(crate) const SHIM: &[u8] = b"shim library bytes (a test payload, never loaded)\n";
pub(crate) const PINS: &[u8] = b"[profile]\nname = \"dev-bf3-b3220-doca-3_5_0098\"\n";

pub(crate) fn manifest(name: &str, kind: &str) -> ArtifactManifest {
    serde_json::from_value(json!({
        "schema": "nv-stx.artifact.v1", "artifact_kind": kind, "name": name, "version": "0.1.0",
        "release_id": "nvidia-shim-0.1.0", "publisher": {"id": "test-publisher", "display": "shim test"},
        "execution_class": "third-party-runtime",
        "target": {"triple": "aarch64-unknown-linux-gnu", "cpu_features": ["neon"], "glibc_max": "2.35", "kernel_min": "5.15",
                   "os": [], "bsp": [], "cards": []},
        "abi": {}, "entrypoints": [], "files": [], "dependencies": [], "privileges": {},
        "resources": {"memory_bytes": 1, "memlock_bytes": 0, "cpu_milli": 1, "hugepages_2m": 0, "disk_bytes": 0},
        "config": {"descriptor_path": "share/config.json", "schema_sha256": nv_stx_package::digest::hex(&sha256(b"{}"))},
        "build": {"source_revision": REV, "source_tree_sha256": "11".repeat(32), "lockfile_sha256": "22".repeat(32),
                  "toolchain_rustc": RUSTC, "records": []},
        "sbom": {"path": "share/sbom.json", "format": "cyclonedx-json"},
        "license": {"spdx": "LicenseRef-test", "redistribution": false},
        "development_only": false, "security_version": 1, "total_size_bytes": 0
    }))
    .unwrap()
}

pub(crate) struct Keys {
    pub(crate) publisher: Ed25519KeyPair,
    pub(crate) builder: Ed25519KeyPair,
}

pub(crate) fn keys() -> Keys {
    Keys {
        publisher: Ed25519KeyPair::from_seed_unchecked(&sha256(b"shim test publisher")).unwrap(),
        builder: Ed25519KeyPair::from_seed_unchecked(&sha256(b"shim test builder")).unwrap(),
    }
}

pub(crate) fn key_json(id: &str, pk: &[u8]) -> Value {
    json!({"key_id": id, "alg": "ed25519", "public_key": b64_encode(pk),
           "fingerprint": format!("sha256:{}", nv_stx_package::digest::hex(&sha256(pk)))})
}

pub(crate) fn policy(k: &Keys) -> TrustPolicy {
    let p = json!({
        "schema": "nv-stx.trust-policy.v1", "policy_class": "fixture", "generation": 7, "roots": [],
        "publishers": [{"publisher_id": "test-publisher", "keys": [key_json("fixture-test-publisher", k.publisher.public_key().as_ref())],
                        "allowed_kinds": ["native-dependency"], "allowed_classes": ["third-party-runtime"]}],
        "builders": [{"builder_id": "test-builder", "keys": [key_json("fixture-test-builder", k.builder.public_key().as_ref())],
                      "allowed_source_repos": [REPO]}],
        "freshness": {"sequence": 4, "issued_at_s": NOW - 60, "expires_at_s": NOW + 86_400, "revoked_digests": [], "revoked_keys": [],
                      "min_security_version": {}},
        "freshness_max_age_s": 86_400, "anti_rollback": {}
    });
    TrustPolicy::from_json(&serde_json::to_vec(&p).unwrap()).unwrap()
}

pub(crate) fn envelope(t: &str, body: &[u8], id: &str, kp: &Ed25519KeyPair) -> Vec<u8> {
    serde_json::to_vec(&json!({"payloadType": t, "payload": b64_encode(body),
                               "signatures": [{"keyid": id, "sig": b64_encode(kp.sign(&pae(t, body)).as_ref())}]}))
    .unwrap()
}

/// The `.nvx` of `m` shipping `files` (path, bytes); signed by `k` when given.
pub(crate) fn build(m: ArtifactManifest, files: &[(&str, &[u8])], k: Option<&Keys>) -> Vec<u8> {
    let (sbom, cfg) = (b"{\"bomFormat\":\"CycloneDX\"}".to_vec(), b"{}".to_vec());
    let mut wf: Vec<WriterFile<'_>> = files
        .iter()
        .map(|(p, b)| WriterFile {
            path: (*p).into(),
            mode: FileMode::ReadOnly,
            source: b,
        })
        .collect();
    wf.push(WriterFile {
        path: "share/sbom.json".into(),
        mode: FileMode::ReadOnly,
        source: &sbom,
    });
    wf.push(WriterFile {
        path: "share/config.json".into(),
        mode: FileMode::ReadOnly,
        source: &cfg,
    });
    let w = ArtifactWriter::new(m, wf).unwrap();
    let envs = match k {
        None => vec![],
        Some(k) => {
            let rel = w.release_statement_payload().unwrap();
            let prov = serde_json::to_vec(&json!({
                "_type": "https://in-toto.io/Statement/v1",
                "subject": [{"name": SHIM_NAME, "digest": {"sha256": nv_stx_package::digest::hex(w.artifact_digest().as_bytes())}}],
                "predicateType": "https://slsa.dev/provenance/v1",
                "predicate": {"buildDefinition": {"buildType": "https://nv-stx.invalid/build/xtask-dist/v1",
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
    };
    let mut out = Vec::new();
    w.write_to(&mut out, &envs).unwrap();
    out
}

pub(crate) fn platform() -> PlatformFacts {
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

pub(crate) fn verify(blob: &[u8], trust: Option<&TrustPolicy>) -> Verified {
    let pf = platform();
    let vp = VerificationPolicy {
        mode: match trust {
            Some(_) => AdmissionMode::Production,
            None => AdmissionMode::Development {
                epoch: NonZeroU64::new(3).unwrap(),
            },
        },
        trust,
        platform: &pf,
        abi_basis: nv_stx_package::AbiBasis::InstalledHost,
        staging_budget_bytes: 1 << 31,
        expected_digest: None,
        now_unix_s: Some(NOW),
        install_authority: InstallAuthority::Node,
        ceilings: None,
    };
    verify_slice(blob, &vp).expect("verified")
}

/// The `0x8030` record the agent journals for `v` (`record_of`'s fields that `resolve` reads, from the verifier's
/// outcome alone).
pub(crate) fn record(v: &Verified) -> StagedArtifactRecord {
    let (mode, development_epoch) = match v.mode {
        AdmissionMode::Production => (Mode::Production, None),
        AdmissionMode::Development { epoch } => (Mode::Development, Some(epoch.get())),
    };
    StagedArtifactRecord {
        artifact: v.artifact_digest.0,
        kind: v.manifest.artifact_kind,
        name: v.manifest.name.clone(),
        version: v.manifest.version.clone(),
        mode,
        development_epoch,
        signature_status: match v.signature_status {
            SignatureStatus::Verified => SignatureCode::Verified,
            SignatureStatus::NotRequiredDevelopment => SignatureCode::NotRequiredDevelopment,
        },
        provenance_status: ProvenanceCode::Verified,
        signers: Vec::new(),
        builder: None,
        trust_generation: v.trust_generation,
        trust_timestamp_sequence: None,
        platform_match: Vec::new(),
        verified_at_journal_seq: 1,
        verifier_version: "test".into(),
        staged_state: StagedState::Staged,
        upload_id: PackageUploadId::from_bytes([1; 16]).unwrap(),
        owner: PrincipalId::from_bytes([2; 16]).unwrap(),
        release_id: v.manifest.release_id.clone(),
        removal: None,
    }
}

pub(crate) struct Tmp(pub(crate) PathBuf);
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
pub(crate) fn tmp(tag: &str) -> Tmp {
    let p = std::env::temp_dir().join(format!("nvstx-admitted-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    Tmp(p.canonicalize().unwrap())
}

/// Lays out `v`'s files under `<root>/<name>/<release_id>/` as the helper's InstallRelease does (each file's bytes
/// from `files`, mode 0644 whatever the umask, as the helper writes a native-dependency's files); returns the release
/// directory.
pub(crate) fn install(root: &Path, v: &Verified, files: &[(&str, &[u8])]) -> PathBuf {
    let dir = root.join(&v.manifest.name).join(&v.manifest.release_id);
    for (p, b) in files {
        let f = dir.join(p);
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(&f, b).unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    dir
}

pub(crate) const FILES: [(&str, &[u8]); 2] = [(SHIM_LIBRARY, SHIM), (VENDOR_PINS, PINS)];
