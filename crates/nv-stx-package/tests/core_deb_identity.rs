//! SEAM-19 §3.16 OD-DEP-34 (a), WP-D0-02 (B): a core `.deb` is installed only when its executables are byte-identical
//! to the verified entrypoints. ALLOW: the `.deb` built from the same binaries passes. DENY: a changed executable, an
//! extra or missing one, a maintainer script, a different `.deb`, a duplicate path and a non-core artifact are refused;
//! the check runs the same in development mode (no mode or flag skips it).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use nv_stx_build::deb::{self, Control, DebSpec, EXEC_MODE, Entry, FILE_MODE};
use nv_stx_package::core_deb::{CORE_BIN_DIR, check_core_deb};
use nv_stx_package::digest::hex;
use nv_stx_package::{
    AdmissionMode, ArtifactManifest, DepCode, ProvenanceStatus, SignatureStatus, Verified,
    artifact_digest, sha256,
};
use serde_json::json;
use std::num::NonZeroU64;

const BINS: [&str; 3] = ["nv-stx-agent", "nv-stx-helper", "nv-stxctl"];
const DEB_NAME: &str = "nv-stx-core_0.1.0_arm64.deb";

fn bin(name: &str) -> Vec<u8> {
    let mut b = b"\x7fELF".to_vec();
    b.extend_from_slice(format!("core binary {name}\n").as_bytes());
    b
}

fn control() -> Control {
    Control {
        package: "nv-stx-core".into(),
        version: "0.1.0".into(),
        architecture: "arm64".into(),
        maintainer: "nv-stx <nv-stx@invalid>".into(),
        section: "admin".into(),
        priority: "optional".into(),
        description: "nv-stx core".into(),
    }
}

/// The core `.deb` of `bins` (name, bytes) plus the usual non-executable files and the `/usr/bin/nv-stxctl` symlink.
fn core_deb(bins: &[(&str, Vec<u8>)], extra: Vec<Entry>) -> Vec<u8> {
    let mut entries: Vec<Entry> = bins
        .iter()
        .map(|(n, b)| Entry::File {
            path: format!("{CORE_BIN_DIR}/{n}"),
            mode: EXEC_MODE,
            bytes: b.clone(),
        })
        .collect();
    entries.push(Entry::File {
        path: "/usr/lib/nv-stx/core/share/supervision-profile.json".into(),
        mode: FILE_MODE,
        bytes: b"{}".to_vec(),
    });
    entries.push(Entry::Symlink {
        path: "/usr/bin/nv-stxctl".into(),
        target: format!("{CORE_BIN_DIR}/nv-stxctl"),
    });
    entries.extend(extra);
    deb::build(&DebSpec {
        control: control(),
        entries,
        mtime: 1_793_491_200,
    })
    .unwrap()
}

fn good_deb() -> Vec<u8> {
    let bins: Vec<_> = BINS.iter().map(|n| (*n, bin(n))).collect();
    core_deb(&bins, vec![])
}

/// A verified core artifact whose entrypoints are `BINS` and whose payload is `payload`.
fn verified(payload: &[u8], kind: &str, mode: AdmissionMode) -> Verified {
    let mut files: Vec<_> = BINS
        .iter()
        .map(|n| {
            let b = bin(n);
            json!({"path": format!("bin/{n}"), "size": b.len(), "sha256": hex(&sha256(&b)), "mode": "0555", "encoding": "none"})
        })
        .collect();
    files.push(
        json!({"path": format!("payload/{DEB_NAME}"), "size": payload.len(),
                      "sha256": hex(&sha256(payload)), "mode": "0444", "encoding": "none"}),
    );
    let manifest: ArtifactManifest = serde_json::from_value(json!({
        "schema": "nv-stx.artifact.v1", "artifact_kind": kind, "name": "nv-stx-core", "version": "0.1.0",
        "release_id": "nv-stx-core-0.1.0", "publisher": {"id": "nv-stx", "display": "nv-stx"},
        "execution_class": "core",
        "target": {"triple": "aarch64-unknown-linux-gnu", "cpu_features": [], "glibc_max": "2.35", "kernel_min": "5.15",
                   "os": [], "bsp": [], "cards": []},
        "abi": {},
        "entrypoints": BINS.iter().map(|n| json!({"name": n, "path": format!("bin/{n}"),
                                                  "kind": if *n == "nv-stx-agent" {"service"} else {"tool"}}))
                                  .collect::<Vec<_>>(),
        "files": files, "dependencies": [], "privileges": {},
        "resources": {"memory_bytes": 1, "memlock_bytes": 0, "cpu_milli": 1, "hugepages_2m": 0, "disk_bytes": 0},
        "build": {"source_revision": "0".repeat(40), "source_tree_sha256": "11".repeat(32), "lockfile_sha256": "22".repeat(32),
                  "toolchain_rustc": "rustc 1.98.1", "records": []},
        "config": {"descriptor_path": "share/config.json", "schema_sha256": hex(&sha256(b"{}"))},
        "sbom": {"path": "share/sbom.json", "format": "cyclonedx-json"},
        "license": {"spdx": "LicenseRef-test", "redistribution": false},
        "development_only": false, "security_version": 1, "total_size_bytes": 0
    }))
    .unwrap();
    Verified {
        artifact_digest: artifact_digest(&serde_json::to_vec(&manifest).unwrap()),
        manifest,
        mode,
        signature_status: SignatureStatus::Verified,
        provenance_status: ProvenanceStatus::Verified,
        signers: vec![],
        builder: None,
        trust_generation: 1,
        trust_timestamp_sequence: None,
        platform_match: vec![],
    }
}

fn dev() -> AdmissionMode {
    AdmissionMode::Development {
        epoch: NonZeroU64::new(1).unwrap(),
    }
}

/// The refusal code of checking `deb` against a verified artifact whose payload is `deb` itself (so only the
/// identity rules decide).
fn rejection(deb: Vec<u8>) -> nv_stx_package::Rejection {
    let v = verified(&deb, "core", AdmissionMode::Production);
    check_core_deb(&v, deb).expect_err("must be refused")
}

fn refused(deb: Vec<u8>, mode: AdmissionMode) -> DepCode {
    let v = verified(&deb, "core", mode);
    check_core_deb(&v, deb).expect_err("must be refused").code
}

#[test]
fn allow_the_deb_built_from_the_verified_binaries_is_installable() {
    let deb = good_deb();
    for mode in [AdmissionMode::Production, dev()] {
        let v = verified(&deb, "core", mode);
        let c = check_core_deb(&v, deb.clone()).expect("the matching .deb passes");
        assert_eq!(
            c.bytes(),
            deb.as_slice(),
            "installs exactly the checked bytes"
        );
        assert_eq!(c.file_name(), DEB_NAME);
        assert_eq!(c.artifact_digest(), v.artifact_digest_text());
    }
}

#[test]
fn deny_an_executable_that_differs_from_its_verified_entrypoint_in_either_mode() {
    let mut bins: Vec<_> = BINS.iter().map(|n| (*n, bin(n))).collect();
    bins[0].1.push(b'!'); // one byte appended to nv-stx-agent
    let deb = core_deb(&bins, vec![]);
    // no flag or mode skips it: production and development refuse alike
    for mode in [AdmissionMode::Production, dev()] {
        assert_eq!(refused(deb.clone(), mode), DepCode::ArtifactDigestMismatch);
    }
}

#[test]
fn deny_an_executable_that_is_no_entrypoint_and_a_missing_entrypoint() {
    let mut bins: Vec<_> = BINS.iter().map(|n| (*n, bin(n))).collect();
    bins.push(("nv-stx-extra", bin("nv-stx-extra")));
    assert_eq!(
        refused(core_deb(&bins, vec![]), AdmissionMode::Production),
        DepCode::ArtifactDigestMismatch
    );
    // an executable outside the core bin directory, even with an entrypoint's bytes
    let outside = Entry::File {
        path: "/usr/lib/nv-stx/core/share/nv-stx-agent".into(),
        mode: EXEC_MODE,
        bytes: bin("nv-stx-agent"),
    };
    let base: Vec<_> = BINS.iter().map(|n| (*n, bin(n))).collect();
    assert_eq!(
        refused(core_deb(&base, vec![outside]), AdmissionMode::Production),
        DepCode::ArtifactDigestMismatch
    );
    let short: Vec<_> = BINS[..2].iter().map(|n| (*n, bin(n))).collect();
    assert_eq!(
        refused(core_deb(&short, vec![]), AdmissionMode::Production),
        DepCode::ArtifactDigestMismatch
    );
}

#[test]
fn deny_bytes_that_are_not_the_verified_payload() {
    let good = good_deb();
    let v = verified(&good, "core", AdmissionMode::Production);
    let mut other = good.clone();
    let last = other.len() - 1;
    other[last] ^= 1;
    assert_eq!(
        check_core_deb(&v, other).unwrap_err().code,
        DepCode::ArtifactDigestMismatch
    );
}

#[test]
fn deny_a_maintainer_script_in_control_tar() {
    // a .deb whose control.tar carries a postinst, built by hand from the good one's members
    let good = good_deb();
    let with_script = add_control_member(&good, "./postinst", b"#!/bin/sh\nexit 0\n");
    assert_eq!(
        refused(with_script, AdmissionMode::Production),
        DepCode::SourceArtifactRejected
    );
}

#[test]
fn deny_a_duplicate_path_a_hardlink_and_a_non_core_artifact() {
    let base: Vec<_> = BINS.iter().map(|n| (*n, bin(n))).collect();
    let good = core_deb(&base, vec![]);
    // a symlink appended at nv-stx-agent's path would replace the checked file when dpkg unpacks
    let dup = append_data_entry(
        &good,
        &format!(".{CORE_BIN_DIR}/nv-stx-agent"),
        b'2',
        0o777,
        b"",
    );
    // each refused for its own rule, not for a malformed hand-made header (the detail names the rule)
    let r = rejection(dup);
    assert_eq!(r.code, DepCode::ArtifactLayoutInvalid);
    assert!(r.detail.contains("twice"), "{}", r.detail);
    let hard = append_data_entry(&good, "./usr/lib/nv-stx/core/hard", b'1', 0o555, b"");
    let r = rejection(hard);
    assert_eq!(r.code, DepCode::ArtifactLayoutInvalid);
    assert!(r.detail.contains("type '1'"), "{}", r.detail);
    // PRESERVE: the same hand-made header for an ordinary file is accepted, so the two above fail on their rule
    let plain = append_data_entry(
        &good,
        "./usr/lib/nv-stx/core/share/x.json",
        b'0',
        0o444,
        b"{}",
    );
    let v = verified(&plain, "core", AdmissionMode::Production);
    assert!(check_core_deb(&v, plain).is_ok());
    let v = verified(&good, "plugin", AdmissionMode::Production);
    let r = check_core_deb(&v, good).unwrap_err();
    assert_eq!(r.code, DepCode::ArtifactLayoutInvalid);
    assert!(r.detail.contains("not a core artifact"), "{}", r.detail);
}

// ------------------------------------------------------------------------------------- hand edits of a built .deb

fn ar_split(deb: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut at = 8;
    let mut out = Vec::new();
    while at < deb.len() {
        let h = &deb[at..at + 60];
        let name = String::from_utf8_lossy(&h[..16]).trim_end().to_owned();
        let size: usize = String::from_utf8_lossy(&h[48..58])
            .trim_end()
            .parse()
            .unwrap();
        out.push((name, deb[at + 60..at + 60 + size].to_vec()));
        at += 60 + size + size % 2;
    }
    out
}

fn ar_join(members: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut out = b"!<arch>\n".to_vec();
    for (name, data) in members {
        let h = format!(
            "{name:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
            0,
            0,
            0,
            "100644",
            data.len()
        );
        out.extend_from_slice(h.as_bytes());
        out.extend_from_slice(data);
        if data.len() % 2 == 1 {
            out.push(b'\n');
        }
    }
    out
}

fn tar_header(name: &str, kind: u8, mode: u32, size: usize) -> [u8; 512] {
    let mut h = [0u8; 512];
    h[..name.len()].copy_from_slice(name.as_bytes());
    h[100..107].copy_from_slice(format!("{mode:07o}").as_bytes());
    h[108..115].copy_from_slice(b"0000000");
    h[116..123].copy_from_slice(b"0000000");
    h[124..135].copy_from_slice(format!("{size:011o}").as_bytes());
    h[136..147].copy_from_slice(b"00000000000");
    h[148..156].copy_from_slice(b"        ");
    h[156] = kind;
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    let sum: u32 = h.iter().map(|b| u32::from(*b)).sum();
    h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    h
}

/// `tar` with one entry appended before its two-block end marker.
fn tar_append(tar: &[u8], name: &str, kind: u8, mode: u32, data: &[u8]) -> Vec<u8> {
    let mut end = tar.len();
    while end >= 512 && tar[end - 512..end].iter().all(|b| *b == 0) {
        end -= 512;
    }
    let mut out = tar[..end].to_vec();
    out.extend_from_slice(&tar_header(name, kind, mode, data.len()));
    out.extend_from_slice(data);
    out.resize(out.len().div_ceil(512) * 512, 0);
    out.resize(out.len() + 1024, 0);
    out
}

fn add_control_member(deb: &[u8], name: &str, data: &[u8]) -> Vec<u8> {
    let mut m = ar_split(deb);
    m[1].1 = tar_append(&m[1].1, name, b'0', 0o755, data);
    ar_join(&m)
}

fn append_data_entry(deb: &[u8], name: &str, kind: u8, mode: u32, data: &[u8]) -> Vec<u8> {
    let mut m = ar_split(deb);
    m[2].1 = tar_append(&m[2].1, name, kind, mode, data);
    ar_join(&m)
}
