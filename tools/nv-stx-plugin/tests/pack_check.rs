//! WP-D1-06 task 4 slice 1: `pack --dir <project> --check` through the built binary, on a real scaffolded project.
//! Exit numbers are literals from SEAM-20 §3.26 (0 success, 2 invalid). The `extension` printed is re-read with the
//! typed reader of nv-stx-package (#292), the schema's verdict, rather than trusted.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

const BIN: &str = env!("CARGO_BIN_EXE_nv-stx-plugin");
const SDK: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/nv-stx-plugin-sdk"
);

static SEQ: AtomicU32 = AtomicU32::new(0);

/// A fresh project `ck-<tag>`; harness health: `cargo` answers and `new` succeeds (else NO DATA, not a tool result).
fn scaffold(tag: &str) -> PathBuf {
    let ok = Command::new("cargo")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    assert!(ok, "harness: cargo missing (NO DATA)");
    let parent = std::env::temp_dir().join(format!(
        "nvstx-pack-check-{tag}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&parent);
    std::fs::create_dir_all(&parent).unwrap();
    let name = format!("ck-{tag}");
    let out = Command::new(BIN)
        .args(["new", &name, "--dir"])
        .arg(&parent)
        .arg("--sdk-path")
        .arg(SDK)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "harness: new: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    parent.join(name)
}

fn check(project: &Path) -> (i32, String, String) {
    let out = Command::new(BIN)
        .args(["pack", "--dir"])
        .arg(project)
        .arg("--check")
        .output()
        .unwrap();
    (
        out.status.code().expect("exited with a code"),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn preserve_a_fresh_project_checks_and_the_extension_reads_back() {
    let p = scaffold("ok");
    let (code, out, err) = check(&p);
    assert_eq!(code, 0, "{err}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    let ext = nv_stx_package::extension::manifest::ExtensionManifest::from_value(&v["extension"])
        .unwrap();
    assert_eq!(
        serde_json::to_value(ext.privileges()).unwrap(),
        v["privileges"]
    );
    assert!(
        v["provisional"]
            .as_array()
            .is_some_and(|a| a.iter().any(|x| x == "worker_resources"))
    );
    // nothing written: --check leaves the project as `new` made it
    assert!(!p.join("target").exists());
    std::fs::remove_dir_all(p.parent().unwrap()).unwrap();
}

/// WP-D2-01 task 2: the checked-in first-party CP-007 validator, a member of the nested `plugins/` workspace, checks
/// with its workspace's lockfile and toolchain pin, and its extension reads back with both template hooks, the
/// `object.pre-publish` gate WP-D2-08 slice 2 adds and the optional `deny-read` bundle's `get.admit` (slice 4).
#[test]
fn preserve_the_first_party_cp007_validator_checks_in_the_nested_workspace() {
    let p = Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../plugins/cp-007-validator"
    ));
    assert!(
        p.join("nv-stx-plugin.toml").is_file(),
        "harness: {} has no nv-stx-plugin.toml (NO DATA)",
        p.display()
    );
    let had_target = p.join("target").exists();
    let (code, out, err) = check(p);
    assert_eq!(code, 0, "{err}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    let ext = nv_stx_package::extension::manifest::ExtensionManifest::from_value(&v["extension"])
        .unwrap();
    assert_eq!(
        serde_json::to_value(ext.privileges()).unwrap(),
        v["privileges"]
    );
    let text = v["extension"].to_string();
    assert!(
        text.contains("\"put.admit\"")
            && text.contains("\"head.admit\"")
            && text.contains("\"object.pre-publish\"")
            && text.contains("\"get.admit\""),
        "{text}"
    );
    // the deny-read bundle is optional: its one hook is declared not required, so pack derives the bundle not required
    let bundles = v["extension"]["bundles"].as_array().unwrap();
    let deny_read: Vec<_> = bundles.iter().filter(|b| b["id"] == "deny-read").collect();
    assert_eq!(deny_read.len(), 1, "{text}");
    assert_eq!(deny_read[0]["required"], false, "{text}");
    assert_eq!(
        deny_read[0]["hooks"],
        serde_json::json!(["get.admit"]),
        "{text}"
    );
    assert_eq!(
        p.join("target").exists(),
        had_target,
        "--check writes nothing"
    );
}

/// EX-M0-18 (S0.15): the two SDK-built sources the WP-D0-12 card kit packs, checked in the nested `plugins/`
/// workspace: `m0-sample-validator` declares only the `put.admit` gate and `dev0-noop` only the optional
/// `object.committed` observer. Each extension reads back with the typed reader, and neither requests a capability.
#[test]
fn preserve_the_m0_sample_validator_and_dev0_noop_check_in_the_nested_workspace() {
    for (dir, hook, absent) in [
        (
            "m0-sample-validator",
            "\"put.admit\"",
            "\"object.committed\"",
        ),
        ("dev0-noop", "\"object.committed\"", "\"put.admit\""),
    ] {
        let p = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../plugins")
            .join(dir);
        assert!(
            p.join("nv-stx-plugin.toml").is_file(),
            "harness: {} has no nv-stx-plugin.toml (NO DATA)",
            p.display()
        );
        let had_target = p.join("target").exists();
        let (code, out, err) = check(&p);
        assert_eq!(code, 0, "{dir}: {err}");
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        let ext =
            nv_stx_package::extension::manifest::ExtensionManifest::from_value(&v["extension"])
                .unwrap();
        assert_eq!(
            serde_json::to_value(ext.privileges()).unwrap(),
            v["privileges"]
        );
        let text = v["extension"].to_string();
        assert!(
            text.contains(hook) && !text.contains(absent),
            "{dir}: {text}"
        );
        assert_eq!(
            p.join("target").exists(),
            had_target,
            "{dir}: --check writes nothing"
        );
    }
}

#[test]
fn deny_an_unknown_author_manifest_key_exits_2() {
    let p = scaffold("typo");
    let m = p.join("nv-stx-plugin.toml");
    let mut s = std::fs::read_to_string(&m).unwrap();
    s.push_str("\n[propreties]\nstreaming = true\n");
    std::fs::write(&m, s).unwrap();
    let (code, out, err) = check(&p);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("propreties"), "{err}");
    assert!(out.trim().is_empty(), "{out}");
    std::fs::remove_dir_all(p.parent().unwrap()).unwrap();
}
