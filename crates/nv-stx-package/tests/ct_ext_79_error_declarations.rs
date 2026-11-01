//! SEAM-16 step-8 extension checks through `verify_slice` (SEAM-16 0.3 §3.6), mainly CT-EXT-79's unit half (V12,
//! §3.4.2 `errors[]`): a development `plugin` artifact whose `extension.errors[]` is invalid is refused at SEAM-19
//! step 8 with `EXT_PACKAGE_REJECTED` (`error_declaration_invalid`); the same artifact with valid declarations passes
//! V10 and V12 and is then still refused, because V8, V9, V11 and V10's authority half are not implemented (fail
//! closed). V10's class consistency (`manifest_inconsistent`) runs first. CT-EXT-79 is `unit + real-card` (DEV-2);
//! the domain `0x7F` registration half belongs to installation and is not tested here.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::num::NonZeroU64;

use nv_stx_package::manifest::FileMode;
use nv_stx_package::{
    AdmissionMode, ArtifactDigest, ArtifactManifest, ArtifactWriter, DepCode, PlatformFacts,
    VerificationPolicy, VerifyError, WriterFile, sha256, verify_slice,
};
use serde_json::{Value, json};

const REV: &str = "0123456789abcdef0123456789abcdef01234567";
const RUSTC: &str = "rustc 1.98.1 (48a229cea 2026-09-01)";

fn elf() -> Vec<u8> {
    let mut h = vec![0u8; 64];
    h[..4].copy_from_slice(b"\x7fELF");
    h[4] = 2;
    h[5] = 1;
    h[6] = 1;
    h[16..18].copy_from_slice(&2u16.to_le_bytes());
    h[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
    h.extend_from_slice(b"ct-ext-79 worker\n");
    h
}

fn record(bin: &[u8]) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "schema": "nv-stx.workspace.build-record.v1", "artifact": "worker", "package": "worker", "version": "0.3.0",
        "artifact_class": "card", "profile": "release", "target": "aarch64-unknown-linux-gnu", "cpu_baseline": "neon",
        "features": [], "source": {"revision": REV, "dirty": false, "tree_sha256": "11".repeat(32)},
        "lockfile_sha256": "22".repeat(32), "dependency_closure_sha256": "33".repeat(32),
        "toolchain": {"rustc": RUSTC, "cargo": "cargo 1.98.1", "host": "aarch64-unknown-linux-gnu", "linker": "cc"},
        "builder": {"image": "test", "network": "offline", "kind": "native-aarch64"}, "native_sdk": null,
        "binary": {"sha256": nv_stx_package::digest::hex(&sha256(bin)), "size_bytes": bin.len(), "build_id": "44".repeat(20),
                   "elf_machine": "AArch64", "glibc_max": "GLIBC_2.34", "needed": ["libc.so.6"]},
        "debug": {"path": format!(".build-id/44/{}.debug", "44".repeat(19)), "sha256": "55".repeat(32)},
        "sbom": {"sha256": "66".repeat(32)}, "unsafe_inventory": {"sha256": "77".repeat(32)}, "checks": {"elf": "pass"}
    }))
    .unwrap()
}

/// A development `plugin` manifest (class `bucket-plugin`, consistent with V10) whose `extension` object carries
/// `errors`, as JSON so a test can change any field before it is built.
fn manifest_json(errors: Value) -> Value {
    json!({
        "schema": "nv-stx.artifact.v1", "artifact_kind": "plugin", "name": "ct-ext-79", "version": "0.3.0",
        "release_id": "ct-ext-79-0.3.0", "publisher": {"id": "dev-local", "display": "ct-ext-79"},
        "execution_class": "processing-worker",
        "target": {"triple": "aarch64-unknown-linux-gnu", "cpu_features": ["neon"], "glibc_max": "2.35", "kernel_min": "5.15",
                   "os": [], "bsp": [], "cards": []},
        "abi": {}, "entrypoints": [{"name": "worker", "path": "bin/worker", "kind": "worker"}],
        "files": [], "dependencies": [],
        // the canonical projection of the extension below (SEAM-16 0.4 §3.4.2)
        "privileges": {"class": "bucket-plugin", "capabilities": [], "egress_profiles": [],
                       "native_operations": [], "unsafe_exception": false},
        "resources": {"memory_bytes": 1, "memlock_bytes": 0, "cpu_milli": 1, "hugepages_2m": 0, "disk_bytes": 0},
        "config": {"descriptor_path": "share/config.json", "schema_sha256": nv_stx_package::digest::hex(&sha256(b"{}"))},
        "build": {"source_revision": REV, "source_tree_sha256": "11".repeat(32), "lockfile_sha256": "22".repeat(32),
                  "toolchain_rustc": RUSTC, "records": [{"entrypoint": "worker", "path": "share/build-record.json"}]},
        "sbom": {"path": "share/sbom.json", "format": "cyclonedx-json"},
        "license": {"spdx": "LicenseRef-test", "redistribution": false},
        "development_only": true, "security_version": 1, "total_size_bytes": 0,
        "extension": {"class": "bucket-plugin", "errors": errors,
                      "unsafe_inventory": {"forbid_unsafe": true, "unsafe_crates": [], "ffi": []}}
    })
}

fn build(manifest: Value) -> (Vec<u8>, ArtifactDigest) {
    let template: ArtifactManifest = serde_json::from_value(manifest).unwrap();
    let bin = elf();
    let rec = record(&bin);
    let sbom = b"{\"bomFormat\":\"CycloneDX\"}".to_vec();
    let cfg = b"{}".to_vec();
    let files = vec![
        WriterFile {
            path: "bin/worker".into(),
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
    let mut out = Vec::new();
    w.write_to(&mut out, &[]).unwrap();
    (out, w.artifact_digest())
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

/// Verifies in development mode and returns the refusal (code, step, detail); every case here is refused.
fn refusal(errors: Value) -> (DepCode, u8, String) {
    refusal_of(manifest_json(errors))
}

fn refusal_of(manifest: Value) -> (DepCode, u8, String) {
    let (bytes, digest) = build(manifest);
    let pf = platform();
    let policy = VerificationPolicy {
        mode: AdmissionMode::Development {
            epoch: NonZeroU64::new(3).unwrap(),
        },
        trust: None,
        platform: &pf,
        staging_budget_bytes: 1 << 31,
        expected_digest: Some(digest),
        now_unix_s: None,
    };
    match verify_slice(&bytes, &policy) {
        Err(VerifyError::Rejected(r)) => (r.code, r.step(), r.detail),
        Ok(_) => panic!("a plugin artifact passed verification: V8-V11 are not implemented"),
        Err(e) => panic!("no verdict: {e:?}"),
    }
}

fn decl(code: &str, kind: &str, retry: &str) -> Value {
    json!({ "code": code, "kind": kind, "retry": retry, "message": "declared failure" })
}

#[test]
fn ct_ext_79_invalid_declarations_are_refused_at_step_8() {
    let cases = [
        (
            "syntax",
            json!([decl("Bad", "internal", "no")]),
            "errors[0].code: invalid syntax",
        ),
        (
            "duplicate",
            json!([decl("a1", "internal", "no"), decl("a1", "not_found", "no")]),
            "errors[1].code: duplicate",
        ),
        (
            "kernel-only kind",
            json!([decl("a1", "fenced", "no")]),
            "errors[0].kind: not a plugin kind",
        ),
        (
            "retry class",
            json!([decl("a1", "internal", "always")]),
            "errors[0].retry: not a retry class",
        ),
    ];
    for (what, errors, detail) in cases {
        let (code, step, got) = refusal(errors);
        assert_eq!(code, DepCode::ExtPackageRejected, "{what}: {got}");
        assert_eq!(code.as_str(), "EXT_PACKAGE_REJECTED");
        assert_eq!(step, 8, "{what}");
        assert_eq!(
            got,
            format!("error_declaration_invalid: {detail}"),
            "{what}"
        );
    }
}

#[test]
fn ct_ext_79_valid_declarations_pass_v12_and_step_8_still_refuses() {
    // the paired positive: V10 and V12 pass (the code is not EXT_PACKAGE_REJECTED), and the artifact is still
    // refused at step 8 because V8, V9, V11 and V10's authority half are not implemented (fail closed)
    let (code, step, detail) = refusal(json!([
        decl("dataset.missing", "validation_failed", "no"),
        decl("sink_down", "dependency_unavailable", "backoff"),
    ]));
    assert_eq!(code, DepCode::ExtensionChecksNotImplemented, "{detail}");
    assert_eq!(step, 8);
    assert_eq!(
        detail,
        "SEAM-16 V8, V9, V11 and V10's authority half are not implemented by this verifier"
    );
}

/// One V10 case: its name, the manifest edit, and the expected `manifest_inconsistent` detail.
type V10Case = (&'static str, fn(&mut Value), &'static str);

/// V10 (SEAM-16 §3.6, `manifest_inconsistent`) at step 8, before V12 (the §3.6 order).
#[test]
fn v10_inconsistent_class_is_refused_at_step_8_before_v12() {
    let good_errors = json!([decl("a1", "internal", "no")]);
    let cases: [V10Case; 6] = [
        (
            "provider with a bucket-plugin class",
            |m| {
                m["artifact_kind"] = json!("provider");
                m["execution_class"] = json!("data-path-provider");
            },
            "extension.class does not match artifact_kind/execution_class",
        ),
        (
            "plugin without an extension object",
            |m| {
                m.as_object_mut().unwrap().remove("extension");
            },
            "a plugin or provider artifact has no extension object",
        ),
        (
            "privileges empty",
            |m| m["privileges"] = json!({}),
            "privileges: not the canonical projection of extension (SEAM-16 §3.4.2)",
        ),
        (
            "a capability requested in privileges only",
            |m| m["privileges"]["capabilities"] = json!(["source.read"]),
            "privileges: not the canonical projection of extension (SEAM-16 §3.4.2)",
        ),
        (
            // nv-stx's #187 ruling: omitting the required inventory fails closed
            "no unsafe_inventory",
            |m| {
                m["extension"]
                    .as_object_mut()
                    .unwrap()
                    .remove("unsafe_inventory");
            },
            "extension.unsafe_inventory: malformed",
        ),
        (
            "unknown class",
            |m| {
                m["extension"]["class"] = json!("tenant-service");
                m["privileges"]["class"] = json!("tenant-service");
            },
            "extension.class: missing or unknown",
        ),
    ];
    for (what, edit, want) in cases {
        let mut m = manifest_json(good_errors.clone());
        edit(&mut m);
        let (code, step, detail) = refusal_of(m);
        assert_eq!(code, DepCode::ExtPackageRejected, "{what}: {detail}");
        assert_eq!(step, 8, "{what}");
        assert_eq!(detail, format!("manifest_inconsistent: {want}"), "{what}");
    }
    // order: an artifact failing both V10 and V12 reports V10
    let mut both = manifest_json(json!([decl("Bad", "internal", "no")]));
    both["privileges"] = json!({});
    let (_, _, detail) = refusal_of(both);
    assert!(detail.starts_with("manifest_inconsistent:"), "{detail}");
}
