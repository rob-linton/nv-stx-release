//! SEAM-19 §3.16 OD-DEP-34 (a), WP-D0-02 (B): a core `.deb` is installed only when its executables are byte-identical
//! to the verified entrypoints. ALLOW: the `.deb` built from the same binaries passes. DENY: a changed executable, an
//! extra or missing one, a maintainer script, a different `.deb`, a duplicate path and a non-core artifact are refused;
//! the check runs the same in development mode (no mode or flag skips it).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use nv_stx_build::deb::{self, Control, DebSpec, EXEC_MODE, Entry, FILE_MODE};
use nv_stx_package::core_deb::{CORE_BIN_DIR, check_core_deb, check_core_deb_pinned};
use nv_stx_package::digest::hex;
use nv_stx_package::json::jcs;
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

/// The manifest of a core artifact whose entrypoints are `BINS` and whose payload is `payload`.
fn manifest_json(payload: &[u8], kind: &str) -> serde_json::Value {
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
    for p in ["share/config.json", "share/sbom.json"] {
        files.push(json!({"path": p, "size": 2, "sha256": hex(&sha256(b"{}")), "mode": "0444", "encoding": "none"}));
    }
    json!({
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
    })
}

/// The manifest's exact bytes, as the container carries them (JCS-canonical).
fn manifest_bytes(payload: &[u8]) -> Vec<u8> {
    jcs(&manifest_json(payload, "core")).unwrap()
}

/// A verified core artifact whose entrypoints are `BINS` and whose payload is `payload`.
fn verified(payload: &[u8], kind: &str, mode: AdmissionMode) -> Verified {
    let manifest: ArtifactManifest = serde_json::from_value(manifest_json(payload, kind)).unwrap();
    let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
    Verified {
        artifact_digest: artifact_digest(&manifest_bytes),
        manifest,
        manifest_bytes,
        mode,
        signature_status: SignatureStatus::Verified,
        provenance_status: ProvenanceStatus::Verified,
        signers: vec![],
        builder: None,
        trust_generation: 1,
        trust_timestamp_sequence: None,
        platform_match: vec![],
        vendor_linked: false,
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

fn code_and_detail(deb: Vec<u8>) -> (DepCode, String) {
    let r = rejection(deb);
    (r.code, r.detail)
}

#[test]
fn deny_a_non_root_owner_a_setuid_entrypoint_and_loose_modes() {
    let good = good_deb();
    let agent = format!(".{CORE_BIN_DIR}/nv-stx-agent");
    let cases: Vec<(&str, Vec<u8>, &str)> = vec![
        (
            "setuid entrypoint",
            retag(&good, 2, &agent, |h| {
                h[100..107].copy_from_slice(b"0004555")
            }),
            "not 0555",
        ),
        (
            "group-writable entrypoint",
            retag(&good, 2, &agent, |h| {
                h[100..107].copy_from_slice(b"0000575")
            }),
            "not 0555",
        ),
        (
            "uid 1000",
            retag(&good, 2, &agent, |h| {
                h[108..115].copy_from_slice(b"0001750")
            }),
            "not owned by root",
        ),
        (
            "uname ubuntu",
            retag(&good, 2, &agent, |h| {
                h[265..297].fill(0);
                h[265..271].copy_from_slice(b"ubuntu");
            }),
            "not owned by root",
        ),
        (
            "0777 bin directory",
            retag(&good, 2, &format!(".{CORE_BIN_DIR}/"), |h| {
                h[100..107].copy_from_slice(b"0000777")
            }),
            "directory",
        ),
        (
            "0755 ./control",
            retag(&good, 1, "./control", |h| {
                h[100..107].copy_from_slice(b"0000755")
            }),
            "wrong type or mode",
        ),
    ];
    for (what, deb, rule) in cases {
        let (code, detail) = code_and_detail(deb);
        assert_eq!(code, DepCode::ArtifactLayoutInvalid, "{what}: {detail}");
        assert!(detail.contains(rule), "{what}: {detail}");
    }
}

#[test]
fn deny_code_that_is_not_an_entrypoint_and_paths_outside_the_core() {
    let base: Vec<_> = BINS.iter().map(|n| (*n, bin(n))).collect();
    let file = |path: &str, bytes: &[u8]| Entry::File {
        path: path.into(),
        mode: FILE_MODE,
        bytes: bytes.to_vec(),
    };
    // a 0444 ELF image or script is still code: refused by content, not mode
    for (path, bytes) in [
        (
            "/usr/lib/nv-stx/core/share/libx.so",
            &b"\x7fELF\x02\x01\x01"[..],
        ),
        ("/usr/lib/nv-stx/core/share/run.sh", &b"#!/bin/sh\nid\n"[..]),
    ] {
        let (code, detail) = code_and_detail(core_deb(&base, vec![file(path, bytes)]));
        assert_eq!(code, DepCode::SourceArtifactRejected, "{path}: {detail}");
    }
    // a path outside the core's install paths, and a second symlink
    let preload = core_deb(&base, vec![file("/etc/ld.so.preload", b"/x.so\n")]);
    let (code, detail) = code_and_detail(preload);
    assert_eq!(code, DepCode::ArtifactLayoutInvalid, "{detail}");
    let link = Entry::Symlink {
        path: "/usr/lib/nv-stx/core/share/shadow".into(),
        target: "/etc/shadow".into(),
    };
    let (code, detail) = code_and_detail(core_deb(&base, vec![link]));
    assert_eq!(code, DepCode::ArtifactLayoutInvalid, "{detail}");
    assert!(detail.contains("the one symlink"), "{detail}");
    // PRESERVE: a unit file and the preset, the core's legitimate files outside its tree, pass
    let ok = core_deb(
        &base,
        vec![
            file("/usr/lib/systemd/system/nv-stx-agent.service", b"[Unit]\n"),
            file(
                "/usr/lib/systemd/system-preset/90-nv-stx.preset",
                b"disable nv-stx-*\n",
            ),
        ],
    );
    let v = verified(&ok, "core", AdmissionMode::Production);
    assert!(check_core_deb(&v, ok).is_ok());
}

#[test]
fn deny_control_fields_beyond_the_core_dialect() {
    let good = good_deb();
    let base = "Package: nv-stx-core\nVersion: 0.1.0\nArchitecture: arm64\nMaintainer: m\nInstalled-Size: 1\n\
                Section: admin\nPriority: optional\nDescription: d\n";
    // PRESERVE: the dialect's control text passes
    let ok = with_control(&good, base);
    let v = verified(&ok, "core", AdmissionMode::Production);
    assert!(check_core_deb(&v, ok).is_ok());
    let bad = [
        format!("{base}Replaces: libc6\n"),
        format!("{base}Depends: libc6\n"),
        format!("{base}Conflicts: x\n"),
        base.replace("Package: nv-stx-core", "Package: libc6"),
        base.replace("Version: 0.1.0", "Version: 0.2.0"),
        base.replace("Architecture: arm64", "Architecture: amd64"),
        base.replace("Description: d", "Description: d\n more"),
        base.replace("Section: admin\n", ""),
    ];
    for text in bad {
        let (code, detail) = code_and_detail(with_control(&good, &text));
        assert_eq!(code, DepCode::SourceArtifactRejected, "{text:?}: {detail}");
    }
}

#[test]
fn deny_non_canonical_paths() {
    let good = good_deb();
    for name in [
        "./usr/lib/nv-stx/core/share/./x.json",
        "./usr//lib/nv-stx/core/share/y.json",
        "./usr/lib/nv-stx/core/share/z.json/",
    ] {
        let (code, detail) = code_and_detail(append_data_entry(&good, name, b'0', 0o444, b"{}"));
        assert_eq!(code, DepCode::ArtifactLayoutInvalid, "{name}");
        assert!(detail.contains("not canonical"), "{name}: {detail}");
    }
}

/// The root updater's form: ALLOW the manifest the agent verified with the payload it names; DENY a manifest that is
/// not the pinned one, a swapped payload under the pinned manifest, and a non-canonical copy of the pinned manifest.
#[test]
fn pinned_manifest_checks_like_the_verified_one() {
    let good = good_deb();
    let mb = manifest_bytes(&good);
    let pin = artifact_digest(&mb);
    let c = check_core_deb_pinned(&mb, &pin, good.clone()).unwrap();
    assert_eq!(c.bytes(), good.as_slice());
    assert_eq!(c.artifact_digest(), pin.to_string());
    // a manifest that is not the one the agent verified (here: one naming another payload)
    let bins: Vec<_> = BINS.iter().map(|n| (*n, bin(n))).collect();
    let other = core_deb(
        &bins,
        vec![Entry::File {
            path: "/usr/lib/nv-stx/core/share/x.json".into(),
            mode: FILE_MODE,
            bytes: b"{}".to_vec(),
        }],
    );
    let r = check_core_deb_pinned(&manifest_bytes(&other), &pin, other.clone()).unwrap_err();
    assert_eq!(r.code, DepCode::ArtifactDigestMismatch, "{}", r.detail);
    // the staged payload swapped after verification: refused under the pinned manifest
    let r = check_core_deb_pinned(&mb, &pin, other).unwrap_err();
    assert_eq!(r.code, DepCode::ArtifactDigestMismatch, "{}", r.detail);
    // the same manifest re-serialised (pretty): another digest, so refused before it is parsed
    let pretty = serde_json::to_vec_pretty(&manifest_json(&good, "core")).unwrap();
    let r = check_core_deb_pinned(&pretty, &pin, good).unwrap_err();
    assert_eq!(r.code, DepCode::ArtifactDigestMismatch, "{}", r.detail);
}

/// SEAM-19 §3.16 and INV-DEP-49 (XO ruling on #1318 M1): in /usr/lib/systemd/system/ only the producer's unit types.
/// The producer ships `nv-stx-provider@.socket` since #1383 (§3.9 core-list text owed), so that one socket unit is one of
/// them. DENY: any other socket name (another `nv-stx-*.socket`, an instance of the template), a timer, a mount, a drop-in
/// directory and a unit with an empty stem stay refused.
#[test]
fn only_the_producers_unit_types_are_installed() {
    let base: Vec<_> = BINS.iter().map(|n| (*n, bin(n))).collect();
    let unit = |name: &str| Entry::File {
        path: format!("/usr/lib/systemd/system/{name}"),
        mode: FILE_MODE,
        bytes: b"[Unit]\n".to_vec(),
    };
    for name in [
        "nv-stx-agent.service",
        "nv-stx-helper.path",
        "nvstx-core.slice",
        "nv-stx-provider@.service",
        "nv-stx-provider@.socket",
    ] {
        let ok = core_deb(&base, vec![unit(name)]);
        let v = verified(&ok, "core", AdmissionMode::Production);
        assert!(check_core_deb(&v, ok).is_ok(), "{name}");
    }
    for name in [
        "nv-stx-x.timer",
        "nv-stx-x.mount",
        "x.service.d",
        "x.socket.d",
        ".service",
        ".socket",
        "nv-stx-x",
        "nv-stx-x.socket",
        "nv-stx-provider@cp-023.socket",
        // refused: an older helper must accept every core .deb; the helper renders it (upgrade test)
        "nv-stx-provider-mgmt@.socket",
    ] {
        let (code, detail) = code_and_detail(core_deb(&base, vec![unit(name)]));
        assert_eq!(code, DepCode::ArtifactLayoutInvalid, "{name}: {detail}");
    }
}

/// Upgrade (XO, zero operator intervention): an installed helper checks a new core `.deb` with its own unit rule, so
/// the core's systemd units stay exactly the set main shipped when cp-020's management socket became helper-rendered
/// (written out here, not read from the producer), and that whole set passes the check. A unit added to
/// `packaging/core/systemd/` fails here first: an older helper might refuse the `.deb` that carries it.
#[test]
fn the_core_unit_set_is_the_one_an_older_helper_accepts() {
    // S2.11 slice 2 adds nvstx-dev-dump@.service: a `.service` an older helper's unit rule already accepts (this test's
    // own check below runs it through that rule); S2.11 slice 3 adds nvstx-dev-profile@.service, the same kind of unit
    const SHIPPED: [&str; 18] = [
        "nv-stx-agent.service",
        "nv-stx-helper.path",
        "nv-stx-helper.service",
        "nv-stx-provider@.service",
        "nv-stx-provider@.socket",
        "nv-stx-updater.path",
        "nv-stx-updater.service",
        "nvstx-core.slice",
        "nvstx-data-workers.slice",
        "nvstx-data.slice",
        "nvstx-dev-dump@.service",
        "nvstx-dev-profile@.service",
        "nvstx-dev.slice",
        "nvstx-kms.slice",
        "nvstx-meta.slice",
        "nvstx-mgmt.slice",
        "nvstx-prov.slice",
        "nvstx.slice",
    ];
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/core/systemd");
    let mut names: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(names, SHIPPED, "{}", dir.display());
    let base: Vec<_> = BINS.iter().map(|n| (*n, bin(n))).collect();
    let units = SHIPPED
        .iter()
        .map(|name| Entry::File {
            path: format!("/usr/lib/systemd/system/{name}"),
            mode: FILE_MODE,
            bytes: std::fs::read(dir.join(name)).unwrap(),
        })
        .collect();
    let ok = core_deb(&base, units);
    let v = verified(&ok, "core", AdmissionMode::Production);
    assert!(check_core_deb(&v, ok).is_ok());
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
    h[265..269].copy_from_slice(b"root");
    h[297..301].copy_from_slice(b"root");
    reseal(&mut h);
    h
}

/// Recomputes a ustar header's checksum after an edit.
fn reseal(h: &mut [u8]) {
    h[148..156].copy_from_slice(b"        ");
    let sum: u32 = h.iter().map(|b| u32::from(*b)).sum();
    h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
}

/// `deb` with the header of `name` in ar member `member` (1 control.tar, 2 data.tar) edited by `f` and resealed.
fn retag(deb: &[u8], member: usize, name: &str, f: impl Fn(&mut [u8])) -> Vec<u8> {
    let mut m = ar_split(deb);
    let t = &mut m[member].1;
    let mut at = 0;
    loop {
        let h = &mut t[at..at + 512];
        assert!(h.iter().any(|b| *b != 0), "{name} not found");
        let n = String::from_utf8_lossy(&h[..100])
            .trim_end_matches('\0')
            .to_owned();
        let size = usize::from_str_radix(
            String::from_utf8_lossy(&h[124..135]).trim_end_matches('\0'),
            8,
        )
        .unwrap();
        if n == name {
            f(h);
            reseal(h);
            return ar_join(&m);
        }
        at += 512 + size.div_ceil(512) * 512;
    }
}

/// `deb` with `./control` replaced by `text`.
fn with_control(deb: &[u8], text: &str) -> Vec<u8> {
    let mut m = ar_split(deb);
    let mut t = tar_header("./", b'5', 0o755, 0).to_vec();
    t.extend_from_slice(&tar_header("./control", b'0', 0o644, text.len()));
    t.extend_from_slice(text.as_bytes());
    t.resize(t.len().div_ceil(512) * 512 + 1024, 0);
    m[1].1 = t;
    ar_join(&m)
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
