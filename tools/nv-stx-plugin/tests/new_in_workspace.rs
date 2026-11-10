//! WP-D2-01 task 2: `nv-stx-plugin new` run with `--dir` at the root of a cargo workspace shaped like the first-party
//! `plugins/` (a virtual workspace with one lockfile and one toolchain pin, OD-WS-05 (a)) makes a workspace member that
//! `pack --check` accepts, and keeps the workspace's members list exact. Without `--sdk-path`, or with `--dir` inside
//! the workspace but not at its root, it refuses and leaves the workspace untouched. Exit numbers are SEAM-20 §3.26
//! literals (0 success, 2 usage).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use std::path::{Path, PathBuf};
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_nv-stx-plugin");
const SDK: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/nv-stx-plugin-sdk"
);
const PIN: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../plugins/rust-toolchain.toml"
);

const PLUGINS_MANIFEST: &str = include_str!("../../../plugins/Cargo.toml");

/// A fresh workspace like `plugins/`: its manifest (`[workspace.package]`, `[workspace.lints]`, the release profile)
/// with an empty members list, and the same toolchain pin. Harness health: `cargo` answers.
fn workspace(tag: &str) -> PathBuf {
    let ok = Command::new("cargo")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    assert!(ok, "harness: cargo missing (NO DATA)");
    let ws = std::env::temp_dir().join(format!("nvstx-new-ws-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&ws);
    std::fs::create_dir_all(&ws).unwrap();
    let open = PLUGINS_MANIFEST.find("members = [").unwrap() + "members = [".len();
    let close = open + PLUGINS_MANIFEST[open..].find(']').unwrap();
    let manifest = format!(
        "{}\n{}",
        &PLUGINS_MANIFEST[..open],
        &PLUGINS_MANIFEST[close..]
    );
    let shape: toml::Value = toml::from_str(&manifest).unwrap();
    assert!(
        shape["workspace"].get("package").is_some() && shape["workspace"].get("lints").is_some(),
        "harness: plugins/Cargo.toml lost its [workspace.package] or [workspace.lints] (NO DATA)"
    );
    std::fs::write(ws.join("Cargo.toml"), manifest).unwrap();
    std::fs::copy(PIN, ws.join("rust-toolchain.toml")).unwrap();
    ws
}

fn run(args: &[&str], dir: &Path) -> (i32, String) {
    let out = Command::new(BIN)
        .args(args)
        .arg("--dir")
        .arg(dir)
        .env_remove("CARGO_TARGET_DIR")
        .output()
        .unwrap();
    (
        out.status.code().expect("exited with a code"),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn members(ws: &Path) -> Vec<String> {
    let v: toml::Value =
        toml::from_str(&std::fs::read_to_string(ws.join("Cargo.toml")).unwrap()).unwrap();
    v["workspace"]["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m.as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn new_in_a_workspace_makes_a_member_that_pack_check_accepts() {
    let ws = workspace("ok");
    for (i, name) in ["probe-a", "probe-b"].into_iter().enumerate() {
        let (code, err) = run(&["new", name, "--sdk-path", SDK], &ws);
        assert_eq!(code, 0, "{err}");
        let p = ws.join(name);
        // a member: the workspace's lockfile and pin, no own lockfile, pin or git repository
        for own in ["Cargo.lock", "rust-toolchain.toml", ".git"] {
            assert!(!p.join(own).exists(), "{name} has its own {own}");
        }
        assert_eq!(members(&ws).len(), i + 1);
        // the workspace's edition, rust-version and lints, never the template's own copies; no first-party
        // metadata outside the checkout's plugins/
        let cargo: toml::Value =
            toml::from_str(&std::fs::read_to_string(p.join("Cargo.toml")).unwrap()).unwrap();
        for k in ["edition", "rust-version"] {
            assert_eq!(
                cargo["package"][k]["workspace"].as_bool(),
                Some(true),
                "{k}"
            );
        }
        assert_eq!(cargo["lints"]["workspace"].as_bool(), Some(true));
        assert!(cargo["lints"].get("rust").is_none() && cargo["package"].get("metadata").is_none());
        assert!(
            std::fs::read_to_string(ws.join("Cargo.lock"))
                .unwrap()
                .contains(&format!("name = \"{name}\"")),
            "the workspace lockfile takes {name}"
        );
        let (code, err) = run(&["pack", "--check"], &p);
        assert_eq!(code, 0, "pack --check {name}: {err}");
    }
    assert_eq!(members(&ws), ["probe-a", "probe-b"]);
    std::fs::remove_dir_all(&ws).unwrap();
}

#[test]
fn new_in_a_workspace_refuses_and_leaves_it_untouched() {
    let ws = workspace("deny");
    let manifest = std::fs::read(ws.join("Cargo.toml")).unwrap();
    // without --sdk-path the member could not resolve the SDK
    let (code, err) = run(&["new", "probe-c"], &ws);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("--sdk-path"), "{err}");
    // inside the workspace but not at its root
    std::fs::create_dir_all(ws.join("sub")).unwrap();
    let (code, err) = run(&["new", "probe-d", "--sdk-path", SDK], &ws.join("sub"));
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("not its root"), "{err}");
    assert_eq!(std::fs::read(ws.join("Cargo.toml")).unwrap(), manifest);
    assert!(!ws.join("Cargo.lock").exists());
    assert!(!ws.join("probe-c").exists() && !ws.join("sub/probe-d").exists());
    std::fs::remove_dir_all(&ws).unwrap();
}
