//! SEAM-16 extension checks through `verify_slice`, mainly CT-EXT-79's unit half (§3.4.2 `errors[]`), as SEAM-16
//! 0.10 states it:
//! - A declaration that breaks the schema shape (code syntax, a kernel-only kind, an unknown retry class, more than
//!   256 characters) is refused at SEAM-19 step 3 (V3, `DEP_MANIFEST_UNKNOWN_REQUIRED`), because step 3 validates the
//!   `extension` object against `schemas/records/ext-package-manifest.v1.schema.json`.
//! - What the schema cannot express (a duplicate code, more than 256 UTF-8 bytes, a Cc or Cf character, a `{`/`}`) is
//!   refused by V12 at step 8 (`EXT_PACKAGE_REJECTED`, `error_declaration_invalid`).
//! - Valid declarations pass V10 and V12, and with every other step-8 check passing (a packed configless descriptor
//!   for V9, node authority and the interim ceilings for V10's authority half and V11) the artifact is admitted.
//!
//! The file also covers V10 (class consistency and the 0.9 cross-field rules, `manifest_inconsistent`) and V12's 0.9
//! author-text rule (`declared_text_invalid`) through the same path. CT-EXT-79 is `unit + real-card` (DEV-2); the
//! domain `0x7F` registration half belongs to installation and is not tested here.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11
#![recursion_limit = "256"] // the complete extension object is one `json!` literal

use std::num::NonZeroU64;

use nv_stx_package::assemble::configless_release_descriptor;
use nv_stx_package::manifest::FileMode;
use nv_stx_package::{
    AdmissionMode, ArtifactDigest, ArtifactManifest, ArtifactWriter, Ceilings, DepCode,
    InstallAuthority, PlatformFacts, VerificationPolicy, VerifyError, WriterFile, sha256,
    verify_slice,
};
use serde_json::{Value, json};

const REV: &str = "0123456789abcdef0123456789abcdef01234567";
const RUSTC: &str = "rustc 1.98.1 (48a229cea 2026-09-01)";

/// The packed configless descriptor of package `ct-ext-79` (SEAM-17 §3.16.2) and its `schema_digest`, so V9 passes.
fn descriptor() -> (Vec<u8>, [u8; 32]) {
    configless_release_descriptor("ct-ext-79", "bucket_binding").unwrap()
}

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
        "config": {"descriptor_path": "share/config.json", "schema_sha256": nv_stx_package::digest::hex(&descriptor().1)},
        "build": {"source_revision": REV, "source_tree_sha256": "11".repeat(32), "lockfile_sha256": "22".repeat(32),
                  "toolchain_rustc": RUSTC, "records": [{"entrypoint": "worker", "path": "share/build-record.json"}]},
        "sbom": {"path": "share/sbom.json", "format": "cyclonedx-json"},
        "license": {"spdx": "LicenseRef-test", "redistribution": false},
        "development_only": true, "security_version": 1, "total_size_bytes": 0,
        // a complete SEAM-16 0.9 extension object: schema-valid (step 3) and V10-consistent (step 8)
        "extension": {
            "extension_version": 1, "required_features": [], "class": "bucket-plugin",
            "hosting": {"modes": ["sandboxed-worker"], "entry": "worker"},
            "native_dependencies": [],
            "hooks": [{"hook": "put.admit", "bundle": "core", "required": true, "mode": "sync"}],
            "bundles": [{"id": "core", "required": true, "hooks": ["put.admit"], "valid_with": []}],
            "provides": [], "capabilities": [], "egress": [], "callbacks": [], "output_schemas": [],
            "worker_resources": {"pids": 32, "fds": 64, "scratch_bytes": 67108864, "output_ratio": 0},
            "properties": {"deterministic": true, "range_independent": true, "streaming": false},
            "processing_profiles": ["metadata-only"], "state_schemas": [],
            "failure_modes": [{"hook": "put.admit", "on_timeout": "deny", "on_error": "deny", "on_crash": "deny"}],
            "errors": errors,
            "compatible_profiles": {"security": [], "transport": []},
            "unsafe_inventory": {"forbid_unsafe": true, "unsafe_crates": [], "ffi": []}
        }
    })
}

fn build(manifest: Value) -> (Vec<u8>, ArtifactDigest) {
    let template: ArtifactManifest = serde_json::from_value(manifest).unwrap();
    let bin = elf();
    let rec = record(&bin);
    let sbom = b"{\"bomFormat\":\"CycloneDX\"}".to_vec();
    let cfg = descriptor().0;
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

/// Verifies in development mode and returns the refusal (code, step, detail).
fn refusal(errors: Value) -> (DepCode, u8, String) {
    refusal_of(manifest_json(errors))
}

/// Verifies under node authority with the interim node ceilings: `Ok` or the refusal (code, step, detail).
fn verdict_of(manifest: Value) -> Result<(), (DepCode, u8, String)> {
    let (bytes, digest) = build(manifest);
    let pf = platform();
    let ceilings = Ceilings::interim_node().unwrap();
    let policy = VerificationPolicy {
        mode: AdmissionMode::Development {
            epoch: NonZeroU64::new(3).unwrap(),
        },
        trust: None,
        platform: &pf,
        abi_basis: nv_stx_package::AbiBasis::InstalledHost,
        staging_budget_bytes: 1 << 31,
        expected_digest: Some(digest),
        now_unix_s: None,
        install_authority: InstallAuthority::Node,
        ceilings: Some(&ceilings),
    };
    match verify_slice(&bytes, &policy) {
        Ok(_) => Ok(()),
        Err(VerifyError::Rejected(r)) => Err((r.code, r.step(), r.detail)),
        Err(e) => panic!("no verdict: {e:?}"),
    }
}

fn refusal_of(manifest: Value) -> (DepCode, u8, String) {
    verdict_of(manifest).expect_err("the case must be refused")
}

fn decl(code: &str, kind: &str, retry: &str) -> Value {
    json!({ "code": code, "kind": kind, "retry": retry, "message": "declared failure" })
}

fn decl_msg(code: &str, message: &str) -> Value {
    json!({ "code": code, "kind": "internal", "retry": "no", "message": message })
}

#[test]
fn ct_ext_79_shape_defects_are_refused_at_step_3() {
    // since SEAM-16 0.10 the schema's `error_decl` shape refuses these before V12 runs (the first failing step decides)
    let cases = [
        (
            "syntax",
            json!([decl("Bad", "internal", "no")]),
            "/errors/0/code",
        ),
        (
            "kernel-only kind",
            json!([decl("a1", "fenced", "no")]),
            "enum",
        ),
        (
            "retry class",
            json!([decl("a1", "internal", "always")]),
            "enum",
        ),
        (
            "more than 256 characters",
            json!([decl_msg("a1", &"m".repeat(257))]),
            "/errors/0/message",
        ),
    ];
    for (what, errors, mention) in cases {
        let (code, step, got) = refusal(errors);
        assert_eq!(code, DepCode::ManifestUnknownRequired, "{what}: {got}");
        assert_eq!(step, 3, "{what}");
        assert!(
            got.starts_with("extension: ") && got.contains(mention),
            "{what}: {got}"
        );
    }
}

#[test]
fn ct_ext_79_v12_refuses_what_the_schema_cannot_express_at_step_8() {
    let cases = [
        (
            "duplicate",
            json!([decl("a1", "internal", "no"), decl("a1", "not_found", "no")]),
            "errors[1].code: duplicate",
        ),
        (
            // 200 characters pass the schema's 256-character bound; 400 bytes break V12's 256-byte bound
            "more than 256 bytes",
            json!([decl_msg("a1", &"é".repeat(200))]),
            "errors[0].message: not plain text of at most 256 bytes",
        ),
        (
            "a format character",
            json!([decl_msg("a1", "dataset \u{202E}missing")]),
            "errors[0].message: not plain text of at most 256 bytes",
        ),
        (
            "a placeholder",
            json!([decl_msg("a1", "dataset {name} missing")]),
            "errors[0].message: not plain text of at most 256 bytes",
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
fn ct_ext_79_valid_declarations_pass_v12_and_the_artifact_is_admitted() {
    // the paired positive: V10 and V12 pass, and so does every other step-8 check (V8, V9, V10's authority half, V11),
    // so the plugin is admitted
    let got = verdict_of(manifest_json(json!([
        decl("dataset.missing", "validation_failed", "no"),
        decl("sink_down", "dependency_unavailable", "backoff"),
    ])));
    assert_eq!(got, Ok(()));
}

/// One case: its name, the manifest edit, and the expected detail (or detail prefix).
type V10Case = (&'static str, fn(&mut Value), &'static str);

/// V10 (SEAM-16 §3.6, `manifest_inconsistent`) at step 8, before V12 (the §3.6 order).
#[test]
fn v10_inconsistent_class_is_refused_at_step_8_before_v12() {
    let good_errors = json!([decl("a1", "internal", "no")]);
    let cases: [V10Case; 3] = [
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
            "a capability requested in privileges only",
            |m| m["privileges"]["capabilities"] = json!(["source.read"]),
            "privileges: not the canonical projection of extension (SEAM-16 §3.4.2)",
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
    let mut both = manifest_json(json!([
        decl("a1", "internal", "no"),
        decl("a1", "not_found", "no")
    ]));
    both["privileges"]["capabilities"] = json!(["source.read"]);
    let (_, _, detail) = refusal_of(both);
    assert!(detail.starts_with("manifest_inconsistent:"), "{detail}");
}

/// Step 3 (SEAM-16 0.9 V3 inside SEAM-19 step 3): what used to reach V10 at step 8 but breaks the schema shape.
#[test]
fn extension_and_privileges_shape_is_refused_at_step_3() {
    let good_errors = json!([decl("a1", "internal", "no")]);
    let cases: [V10Case; 7] = [
        (
            "privileges empty",
            |m| m["privileges"] = json!({}),
            "privileges: ",
        ),
        (
            // nv-stx's #187 ruling: omitting the required inventory fails closed, now at the schema
            "no unsafe_inventory",
            |m| {
                m["extension"]
                    .as_object_mut()
                    .unwrap()
                    .remove("unsafe_inventory");
            },
            "extension: ",
        ),
        (
            "unknown class",
            |m| {
                m["extension"]["class"] = json!("tenant-service");
                m["privileges"]["class"] = json!("tenant-service");
            },
            "privileges: ",
        ),
        (
            "an unknown extension field",
            |m| m["extension"]["hook_plan"] = json!([]),
            "extension: ",
        ),
        (
            "a required feature v1 does not know",
            |m| m["extension"]["required_features"] = json!(["streaming-v2"]),
            "extension.required_features: ",
        ),
        (
            "a critical extension entry v1 does not know",
            |m| {
                m["extension"]["extensions"] =
                    json!({"vendor.flag": {"critical": true, "value": 1}})
            },
            "extension.extensions: ",
        ),
        (
            "a hook declaration without a mode",
            |m| {
                m["extension"]["hooks"][0]
                    .as_object_mut()
                    .unwrap()
                    .remove("mode");
            },
            "extension: ",
        ),
    ];
    for (what, edit, prefix) in cases {
        let mut m = manifest_json(good_errors.clone());
        edit(&mut m);
        let (code, step, detail) = refusal_of(m);
        assert_eq!(code, DepCode::ManifestUnknownRequired, "{what}: {detail}");
        assert_eq!(step, 3, "{what}");
        assert!(detail.starts_with(prefix), "{what}: {detail}");
    }
    // paired positive: a non-critical unknown entry is ignored (INV-EXT-75) and the artifact is admitted
    let mut m = manifest_json(good_errors);
    m["extension"]["extensions"] = json!({"vendor.note": {"critical": false, "value": 1}});
    assert_eq!(verdict_of(m), Ok(()));
}

/// V10's 0.9 cross-field rules and V12's 0.9 author-text rule at step 8.
#[test]
fn v10_cross_field_and_v12_author_text_are_refused_at_step_8() {
    let good_errors = json!([decl("a1", "internal", "no")]);
    let cases: [V10Case; 5] = [
        (
            "a bucket plugin hosted as a provider process",
            |m| m["extension"]["hosting"]["modes"] = json!(["provider-process"]),
            "manifest_inconsistent: hosting.modes: ProviderProcess not allowed for the class",
        ),
        (
            "a required gate that skips on timeout",
            |m| m["extension"]["failure_modes"][0]["on_timeout"] = json!("skip-on-timeout"),
            "manifest_inconsistent: failure_modes: a put.admit policy is outside its class's allowed set",
        ),
        (
            "a bundle whose hooks differ from its declarations",
            |m| m["extension"]["bundles"][0]["hooks"] = json!(["put.admit", "get.admit"]),
            "manifest_inconsistent: bundles: core.hooks differ from the declarations naming it",
        ),
        (
            "a bucket plugin without processing profiles",
            |m| m["extension"]["processing_profiles"] = json!([]),
            "manifest_inconsistent: processing_profiles: a bucket plugin needs at least one",
        ),
        (
            "a capability reason with a right-to-left override",
            |m| {
                m["extension"]["capabilities"] = json!([{"name": "metadata.read", "version": "1", "reason": "read \u{202E}atad"}]);
                m["privileges"]["capabilities"] = json!(["metadata.read"]);
            },
            "declared_text_invalid: capabilities[0].reason: not plain text of at most 256 bytes",
        ),
    ];
    for (what, edit, want) in cases {
        let mut m = manifest_json(good_errors.clone());
        edit(&mut m);
        let (code, step, detail) = refusal_of(m);
        assert_eq!(code, DepCode::ExtPackageRejected, "{what}: {detail}");
        assert_eq!(step, 8, "{what}");
        assert_eq!(detail, want, "{what}");
    }
}
