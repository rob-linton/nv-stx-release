//! WP-D1-06 task 8: `nv-stx-plugin new` and `pack` exit with SEAM-20 §3.26's nv-stxctl codes (its non-run commands).
//! The expected numbers are literals from the §3.26 table text (an oracle independent of `exit_code`): 0 success,
//! 1 internal, 2 usage or request invalid, 5 not found, 6 conflict, 9 not supported, 10 unavailable. Every refusal is
//! paired with the same command succeeding once the defect is removed.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

const BIN: &str = env!("CARGO_BIN_EXE_nv-stx-plugin");
const REV: &str = "0123456789abcdef0123456789abcdef01234567";

static SEQ: AtomicU32 = AtomicU32::new(0);

/// A fresh, empty scratch directory for one test.
fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "nvstx-plugin-exit-{tag}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Runs the tool; returns (exit code, stderr). A run that did not exit with a code is a harness failure.
fn run(args: &[&str]) -> (i32, String) {
    let out = Command::new(BIN)
        .args(args)
        .output()
        .expect("the built nv-stx-plugin runs");
    let code = out.status.code().expect("exited with a code, not a signal");
    (code, String::from_utf8_lossy(&out.stderr).into_owned())
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

/// A minimal AArch64 ELF header, as in `crates/nv-stx-package/tests/dev_pack.rs`.
fn elf() -> Vec<u8> {
    let mut h = vec![0u8; 64];
    h[..4].copy_from_slice(b"\x7fELF");
    h[4] = 2;
    h[5] = 1;
    h[6] = 1;
    h[16..18].copy_from_slice(&2u16.to_le_bytes());
    h[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
    h.extend_from_slice(b"exit-code test entrypoint\n");
    h
}

/// A `cargo xtask dist` output directory for `nv-stxctl` (the record shape of dev_pack.rs).
fn dist(root: &Path) -> PathBuf {
    let d = root.join("nv-stxctl");
    std::fs::create_dir_all(&d).unwrap();
    let bin = elf();
    let rec = json!({
        "schema": "nv-stx.workspace.build-record.v1", "artifact": "nv-stxctl", "package": "nv-stxctl",
        "version": "0.1.0", "artifact_class": "card", "profile": "release", "target": "aarch64-unknown-linux-gnu",
        "cpu_baseline": "neon", "features": [],
        "source": {"revision": REV, "dirty": false, "tree_sha256": "11".repeat(32)},
        "lockfile_sha256": "22".repeat(32), "dependency_closure_sha256": "33".repeat(32),
        "toolchain": {"rustc": "rustc 1.98.1 (48a229cea 2026-09-01)", "cargo": "cargo 1.98.1",
                      "host": "aarch64-unknown-linux-gnu", "linker": "cc"},
        "builder": {"image": "test", "network": "offline", "kind": "native-aarch64"}, "native_sdk": null,
        "binary": {"sha256": nv_stx_package::digest::hex(&nv_stx_package::sha256(&bin)), "size_bytes": bin.len(),
                   "build_id": "44".repeat(20), "elf_machine": "AArch64", "glibc_max": "GLIBC_2.34",
                   "needed": ["libc.so.6", "libgcc_s.so.1"]},
        "debug": {"path": format!(".build-id/44/{}.debug", "44".repeat(19)), "sha256": "55".repeat(32)},
        "sbom": {"sha256": "66".repeat(32)}, "unsafe_inventory": {"sha256": "77".repeat(32)},
        "checks": {"elf": "pass"}
    });
    std::fs::write(d.join("nv-stxctl"), &bin).unwrap();
    std::fs::write(
        d.join("build-record.v1.json"),
        serde_json::to_vec(&rec).unwrap(),
    )
    .unwrap();
    std::fs::write(d.join("sbom.cdx.json"), b"{\"bomFormat\":\"CycloneDX\"}").unwrap();
    std::fs::write(d.join("unsafe-inventory.json"), b"{\"blocks\":[]}").unwrap();
    d
}

/// The pack command line for `dist` as kind `kind`.
fn pack_kind<'a>(dist: &'a str, kind: &'a str, extra: &[&'a str]) -> Vec<&'a str> {
    let mut a = vec![
        "pack",
        "--dist",
        dist,
        "--kind",
        kind,
        "--class",
        "core",
        "--kernel-min",
        "6.8",
        "--memory-bytes",
        "67108864",
        "--cpu-milli",
        "100",
    ];
    a.extend_from_slice(extra);
    a
}

/// A dist output packs as a management-service artifact (nv-stxctl's own kind); `--kind core` from a dist is refused
/// (a core needs the payload .deb that only `cargo xtask package-core --nvx` builds).
fn pack_args<'a>(dist: &'a str, extra: &[&'a str]) -> Vec<&'a str> {
    pack_kind(dist, "management-service", extra)
}

#[test]
fn usage_errors_exit_2() {
    for args in [
        &["frobnicate"][..],
        &[][..],
        &["new"][..],
        &["new", "demo", "--bogus", "x"][..],
        &["new", "9bad"][..],
        &["pack", "--dist"][..],
    ] {
        let (code, err) = run(args);
        assert_eq!(code, 2, "{args:?}: {err}");
        assert!(err.contains("(invalid_argument)"), "{args:?}: {err}");
    }
}

#[test]
fn new_exits_0_then_6_for_an_existing_target() {
    let t = scratch("new");
    // PRESERVE: a fresh target is written
    let (code, err) = run(&["new", "demo", "--dir", s(&t)]);
    assert_eq!(code, 0, "{err}");
    assert!(t.join("demo/Cargo.toml").is_file());
    // DENY: the same target again is a conflict
    let (code, err) = run(&["new", "demo", "--dir", s(&t)]);
    assert_eq!(code, 6, "{err}");
    assert!(
        err.contains("already exists") && err.contains("(already_exists)"),
        "{err}"
    );
    std::fs::remove_dir_all(&t).unwrap();
}

#[test]
fn new_unknown_template_exits_9_and_missing_inputs_exit_5() {
    let t = scratch("new-refusals");
    let (code, err) = run(&["new", "demo", "--template", "nope", "--dir", s(&t)]);
    assert_eq!(code, 9, "{err}");
    let (code, err) = run(&["new", "demo", "--dir", s(&t.join("no-such-dir"))]);
    assert_eq!(code, 5, "{err}");
    let (code, err) = run(&[
        "new",
        "demo",
        "--dir",
        s(&t),
        "--sdk-path",
        "/nonexistent/nv-stx-plugin-sdk",
    ]);
    assert_eq!(code, 5, "{err}");
    // nothing was written by any refusal; the paired positive is the default template into the same directory
    assert_eq!(std::fs::read_dir(&t).unwrap().count(), 0);
    let (code, err) = run(&["new", "demo", "--dir", s(&t)]);
    assert_eq!(code, 0, "{err}");
    std::fs::remove_dir_all(&t).unwrap();
}

#[test]
fn pack_exits_0_then_6_without_force_and_0_with_it() {
    let t = scratch("pack");
    let d = dist(&t);
    let ds = s(&d).to_owned();
    // PRESERVE: a real-shaped dist output packs and self-verifies
    let (code, err) = run(&pack_args(&ds, &[]));
    assert_eq!(code, 0, "{err}");
    assert!(t.join("nv-stxctl.nvx").is_file() && t.join("nv-stxctl.nvx.json").is_file());
    // DENY: the output exists
    let (code, err) = run(&pack_args(&ds, &[]));
    assert_eq!(code, 6, "{err}");
    // and --force replaces it
    let (code, err) = run(&pack_args(&ds, &["--force"]));
    assert_eq!(code, 0, "{err}");
    std::fs::remove_dir_all(&t).unwrap();
}

#[test]
fn pack_refusals_exit_with_their_kind() {
    let t = scratch("pack-refusals");
    let d = dist(&t);
    let ds = s(&d).to_owned();
    // a missing dist directory: not found
    let missing = t.join("absent/nv-stxctl");
    let (code, err) = run(&pack_args(s(&missing), &[]));
    assert_eq!(code, 5, "{err}");
    // a missing --out directory: not found
    let out = t.join("no-such-dir/x.nvx");
    let (code, err) = run(&pack_args(&ds, &["--out", s(&out)]));
    assert_eq!(code, 5, "{err}");
    // a build record that exists but is not I-JSON: request invalid (validation_failed)
    let rec = d.join("build-record.v1.json");
    let good = std::fs::read(&rec).unwrap();
    std::fs::write(&rec, b"{\"schema\": 1, \"schema\": 2}").unwrap();
    let (code, err) = run(&pack_args(&ds, &[]));
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("(validation_failed)"), "{err}");
    // paired positive: the same dist with the record restored packs
    std::fs::write(&rec, good).unwrap();
    let (code, err) = run(&pack_args(&ds, &[]));
    assert_eq!(code, 0, "{err}");
    std::fs::remove_dir_all(&t).unwrap();
}

/// SEAM-19 INV-DEP-51: `pack --dist ... --kind core` assembles a core with no payload/*.deb, which the root updater
/// refuses on the card (core_update.rs, core_deb.rs); pack refuses it first and names `cargo xtask package-core --nvx`.
#[test]
fn pack_kind_core_from_a_dist_is_refused_and_names_package_core() {
    let t = scratch("pack-core-no-deb");
    let d = dist(&t);
    let ds = s(&d).to_owned();
    // DENY: a deb-less core is refused as invalid input, and nothing is written
    let (code, err) = run(&pack_kind(&ds, "core", &[]));
    assert_eq!(code, 2, "{err}");
    assert!(
        err.contains("(validation_failed)")
            && err.contains("payload/*.deb")
            && err.contains("cargo xtask package-core --nvx")
            && err.contains("--development-only"),
        "{err}"
    );
    assert!(!t.join("nv-stxctl.nvx").exists() && !t.join("nv-stxctl.nvx.json").exists());
    // ALLOW: the same dist output as a non-core kind packs and self-verifies
    let (code, err) = run(&pack_args(&ds, &[]));
    assert_eq!(code, 0, "{err}");
    assert!(t.join("nv-stxctl.nvx").is_file());
    std::fs::remove_dir_all(&t).unwrap();
}
