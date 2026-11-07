//! CT-EXT-83: SEAM-16 V8's extension part, the byte rules of §3.6.1 (0.11), through the real verifier.
//!
//! Every refusal is paired with an acceptance that differs from it in one place. An accepted case passes V8 and every
//! later step-8 check (a packed configless descriptor for V9, node authority and the interim ceilings for V10's
//! authority half and V11), so "passes V8" shows from outside as an admitted plugin.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation
)] // an integration-test file; SEAM-01 §3.11
#![recursion_limit = "256"] // the complete extension object is one `json!` literal

use std::num::NonZeroU64;

use nv_stx_package::assemble::configless_release_descriptor;
use nv_stx_package::manifest::FileMode;
use nv_stx_package::{
    AdmissionMode, ArtifactManifest, ArtifactWriter, Ceilings, DepCode, InstallAuthority,
    PlatformFacts, VerificationPolicy, VerifyError, WriterFile, sha256, verify_slice,
};

/// The packed configless descriptor of package `ct-ext-83` (SEAM-17 §3.16.2) and its `schema_digest`, so V9 passes.
fn descriptor() -> (Vec<u8>, [u8; 32]) {
    configless_release_descriptor("ct-ext-83", "bucket_binding").unwrap()
}
use serde_json::{Value, json};

const REV: &str = "0123456789abcdef0123456789abcdef01234567";
const RUSTC: &str = "rustc 1.98.1 (48a229cea 2026-09-01)";
const LOADER: &[u8] = b"/lib/ld-linux-aarch64.so.1\0";

/// An aarch64 ELF with `PT_INTERP`, one `PT_LOAD` and a `PT_DYNAMIC` naming `needed` (the layout step 9 reads).
fn elf(needed: &[&str]) -> Vec<u8> {
    let nph = 3usize;
    let mut b = vec![0u8; 64 + nph * 56];
    b[0..4].copy_from_slice(b"\x7fELF");
    b[4] = 2;
    b[5] = 1;
    b[6] = 1;
    b[16..18].copy_from_slice(&2u16.to_le_bytes());
    b[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
    b[0x20..0x28].copy_from_slice(&64u64.to_le_bytes());
    b[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
    b[0x38..0x3A].copy_from_slice(&(nph as u16).to_le_bytes());
    let interp_off = b.len() as u64;
    b.extend_from_slice(LOADER);
    let strtab_off = b.len() as u64;
    let mut offs = Vec::new();
    b.push(0);
    for n in needed {
        offs.push(b.len() as u64 - strtab_off);
        b.extend_from_slice(n.as_bytes());
        b.push(0);
    }
    let strsz = b.len() as u64 - strtab_off;
    while !b.len().is_multiple_of(8) {
        b.push(0);
    }
    let dyn_off = b.len() as u64;
    let ent = |t: u64, v: u64, b: &mut Vec<u8>| {
        b.extend_from_slice(&t.to_le_bytes());
        b.extend_from_slice(&v.to_le_bytes());
    };
    for o in &offs {
        ent(1, *o, &mut b); // DT_NEEDED
    }
    ent(5, strtab_off, &mut b); // DT_STRTAB
    ent(10, strsz, &mut b); // DT_STRSZ
    ent(0, 0, &mut b); // DT_NULL
    let dyn_len = b.len() as u64 - dyn_off;
    let total = b.len() as u64;
    let ph = |i: usize, t: u32, off: u64, sz: u64, b: &mut Vec<u8>| {
        let h = 64 + i * 56;
        b[h..h + 4].copy_from_slice(&t.to_le_bytes());
        b[h + 8..h + 16].copy_from_slice(&off.to_le_bytes());
        b[h + 16..h + 24].copy_from_slice(&off.to_le_bytes());
        b[h + 32..h + 40].copy_from_slice(&sz.to_le_bytes());
    };
    ph(0, 1, 0, total, &mut b); // PT_LOAD
    ph(1, 2, dyn_off, dyn_len, &mut b); // PT_DYNAMIC
    ph(2, 3, interp_off, LOADER.len() as u64, &mut b); // PT_INTERP
    b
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

/// One case: what the worker needs, what the package declares, whether the entrypoint has a build record, and the
/// extra files under `data/`.
struct Case {
    needed: Vec<&'static str>,
    declared: Vec<&'static str>,
    record: bool,
    data: Vec<(&'static str, Vec<u8>)>,
}

impl Case {
    fn new(needed: &[&'static str]) -> Self {
        Case {
            needed: needed.to_vec(),
            declared: Vec::new(),
            record: true,
            data: Vec::new(),
        }
    }
    fn declare(mut self, soname: &'static str) -> Self {
        self.declared.push(soname);
        self
    }
    fn without_record(mut self) -> Self {
        self.record = false;
        self
    }
    fn with_data(mut self, path: &'static str, bytes: &[u8]) -> Self {
        self.data.push((path, bytes.to_vec()));
        self
    }
}

fn manifest(case: &Case) -> Value {
    let deps: Vec<Value> = case
        .declared
        .iter()
        .map(|s| {
            json!({"name": "qualified-lib", "soname": s, "version": "1.0", "sha256": "3c".repeat(32),
                   "qualification_ref": "nvq-native-test"})
        })
        .collect();
    let records = if case.record {
        json!([{"entrypoint": "worker", "path": "share/build-record.json"}])
    } else {
        json!([])
    };
    json!({
        "schema": "nv-stx.artifact.v1", "artifact_kind": "plugin", "name": "ct-ext-83", "version": "0.3.0",
        "release_id": "ct-ext-83-0.3.0", "publisher": {"id": "dev-local", "display": "ct-ext-83"},
        "execution_class": "processing-worker",
        "target": {"triple": "aarch64-unknown-linux-gnu", "cpu_features": ["neon"], "glibc_max": "2.35", "kernel_min": "5.15",
                   "os": [], "bsp": [], "cards": []},
        "abi": {}, "entrypoints": [{"name": "worker", "path": "bin/worker", "kind": "worker"}],
        "files": [], "dependencies": [],
        "privileges": {"class": "bucket-plugin", "capabilities": [], "egress_profiles": [],
                       "native_operations": [], "unsafe_exception": false},
        "resources": {"memory_bytes": 1, "memlock_bytes": 0, "cpu_milli": 1, "hugepages_2m": 0, "disk_bytes": 0},
        "config": {"descriptor_path": "share/config.json", "schema_sha256": nv_stx_package::digest::hex(&descriptor().1)},
        "build": {"source_revision": REV, "source_tree_sha256": "11".repeat(32), "lockfile_sha256": "22".repeat(32),
                  "toolchain_rustc": RUSTC, "records": records},
        "sbom": {"path": "share/sbom.json", "format": "cyclonedx-json"},
        "license": {"spdx": "LicenseRef-test", "redistribution": false},
        "development_only": true, "security_version": 1, "total_size_bytes": 0,
        "extension": {
            "extension_version": 1, "required_features": [], "class": "bucket-plugin",
            "hosting": {"modes": ["sandboxed-worker"], "entry": "worker"},
            "native_dependencies": deps,
            "hooks": [{"hook": "put.admit", "bundle": "core", "required": true, "mode": "sync"}],
            "bundles": [{"id": "core", "required": true, "hooks": ["put.admit"], "valid_with": []}],
            "provides": [], "capabilities": [], "egress": [], "callbacks": [], "output_schemas": [],
            "worker_resources": {"pids": 32, "fds": 64, "scratch_bytes": 67108864, "output_ratio": 0},
            "properties": {"deterministic": true, "range_independent": true, "streaming": false},
            "processing_profiles": ["metadata-only"], "state_schemas": [],
            "failure_modes": [{"hook": "put.admit", "on_timeout": "deny", "on_error": "deny", "on_crash": "deny"}],
            "errors": [],
            "compatible_profiles": {"security": [], "transport": []},
            "unsafe_inventory": {"forbid_unsafe": true, "unsafe_crates": [], "ffi": []}
        }
    })
}

/// Builds the case and verifies it in development mode under node authority with the interim node ceilings; returns
/// `Ok` or the refusal (code, step, detail).
fn verdict(case: &Case) -> Result<(), (DepCode, u8, String)> {
    let template: ArtifactManifest = serde_json::from_value(manifest(case)).unwrap();
    let bin = elf(&case.needed);
    let rec = record(&bin);
    let sbom = b"{\"bomFormat\":\"CycloneDX\"}".to_vec();
    let cfg = descriptor().0;
    let mut files = vec![WriterFile {
        path: "bin/worker".into(),
        mode: FileMode::Executable,
        source: &bin,
    }];
    if case.record {
        files.push(WriterFile {
            path: "share/build-record.json".into(),
            mode: FileMode::ReadOnly,
            source: &rec,
        });
    }
    files.push(WriterFile {
        path: "share/sbom.json".into(),
        mode: FileMode::ReadOnly,
        source: &sbom,
    });
    files.push(WriterFile {
        path: "share/config.json".into(),
        mode: FileMode::ReadOnly,
        source: &cfg,
    });
    for (p, d) in &case.data {
        files.push(WriterFile {
            path: (*p).into(),
            mode: FileMode::ReadOnly,
            source: d,
        });
    }
    let w = ArtifactWriter::new(template, files).unwrap();
    let mut bytes = Vec::new();
    w.write_to(&mut bytes, &[]).unwrap();
    let pf = PlatformFacts {
        triple: "aarch64-unknown-linux-gnu".into(),
        cpu_features: vec!["neon".into()],
        glibc: "2.39".into(),
        kernel: "6.8".into(),
        os: "ubuntu-24.04".into(),
        bsp: "BF-BSP-4.16.0".into(),
        doca: None,
        card: "bf3-b3220".into(),
        ..PlatformFacts::default()
    };
    let ceilings = Ceilings::interim_node().unwrap();
    let policy = VerificationPolicy {
        mode: AdmissionMode::Development {
            epoch: NonZeroU64::new(3).unwrap(),
        },
        trust: None,
        platform: &pf,
        abi_basis: nv_stx_package::AbiBasis::InstalledHost,
        staging_budget_bytes: 1 << 31,
        expected_digest: Some(w.artifact_digest()),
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

/// Refused by V8 with `subcode`.
fn refused(case: &Case, subcode: &str) {
    let (code, step, detail) = verdict(case).expect_err(subcode);
    assert_eq!(
        (code, step),
        (DepCode::ExtPackageRejected, 8),
        "{subcode}: {detail}"
    );
    assert!(
        detail.starts_with(&format!("{subcode}: ")),
        "want {subcode}, got {detail}"
    );
}

/// Passes V8 and every later step-8 check: the plugin is admitted.
fn passes(case: &Case) {
    assert_eq!(verdict(case), Ok(()));
}

const BASE: [&str; 3] = ["libc.so.6", "libgcc_s.so.1", "ld-linux-aarch64.so.1"];

#[test]
fn ct_ext_83_base_set_passes() {
    passes(&Case::new(&BASE));
    passes(&Case::new(&[
        "libc.so.6",
        "libm.so.6",
        "libgcc_s.so.1",
        "libpthread.so.0",
        "libdl.so.2",
        "librt.so.1",
        "libutil.so.1",
    ]));
    passes(&Case::new(&[]));
}

#[test]
fn ct_ext_83_a_an_entrypoint_without_a_build_record_is_a_foreign_language_worker() {
    refused(
        &Case::new(&BASE).without_record(),
        "foreign_language_worker",
    );
    passes(&Case::new(&BASE));
}

#[test]
fn ct_ext_83_b_an_undeclared_cxx_runtime_is_a_foreign_language_worker() {
    for rt in ["libstdc++.so.6", "libc++.so.1", "libc++abi.so.1"] {
        refused(&Case::new(&["libc.so.6", rt]), "foreign_language_worker");
        passes(&Case::new(&["libc.so.6", rt]).declare(rt));
    }
}

#[test]
fn ct_ext_83_c_an_undeclared_library_is_refused_and_a_declared_soname_passes() {
    refused(
        &Case::new(&["libc.so.6", "libfoo.so.1"]),
        "undeclared_native_dependency",
    );
    passes(&Case::new(&["libc.so.6", "libfoo.so.1"]).declare("libfoo.so.1"));
    // exact soname match only (OD-EXT-33 (a)): a near miss is undeclared
    refused(
        &Case::new(&["libc.so.6", "libfoo.so.1"]).declare("libfoo.so.2"),
        "undeclared_native_dependency",
    );
    // the base set's loader is the triple's own: the x86-64 loader under an aarch64 target is undeclared
    refused(
        &Case::new(&["libc.so.6", "ld-linux-x86-64.so.2"]),
        "undeclared_native_dependency",
    );
}

#[test]
fn ct_ext_83_b_comes_before_c_within_an_entrypoint() {
    // both an undeclared library and an undeclared C++ runtime: rule b decides (§3.6.1 order)
    refused(
        &Case::new(&["libfoo.so.1", "libstdc++.so.6"]),
        "foreign_language_worker",
    );
}

#[test]
fn ct_ext_83_d_a_script_or_elf_outside_bin_and_lib_is_refused() {
    refused(
        &Case::new(&BASE).with_data("data/run.sh", b"#!/bin/sh\necho hi\n"),
        "foreign_language_worker",
    );
    refused(
        &Case::new(&BASE).with_data("data/blob", &elf(&["libc.so.6"])),
        "foreign_language_worker",
    );
    passes(&Case::new(&BASE).with_data("data/model.bin", b"\x00\x01weights"));
    passes(&Case::new(&BASE).with_data("data/tiny", b"#"));
}
