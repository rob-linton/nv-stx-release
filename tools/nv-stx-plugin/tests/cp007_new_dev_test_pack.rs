//! WP-D2-01 slice 2 (S3.1): a plugin author's loop on the reference plugin CP-007, a member of the nested `plugins/`
//! workspace, through the real `nv-stx-plugin` binary:
//! 1. `new nv-stx-cp-007-validator` renders exactly the checked-in manifest and descriptor of
//!    `plugins/cp-007-validator` (the plugin's name is its package name; SEAM-01 §3.1 names a `plugins/` package after
//!    its directory with the `nv-stx-` prefix); its hooks are author code (WP-D2-08);
//! 2. `dev` invokes it;
//! 3. `test --host-only` runs its unit tests with the workspace's lock;
//! 4. `pack --check` derives its extension manifest, whose entry is the binary cargo builds;
//! 5. (slice 3, aarch64 builder) `pack` builds it into a self-verified `.nvx`.
//!
//! Exit numbers are SEAM-20 §3.26 literals. Local development, never isolation evidence (SEAM-16 INV-EXT-68).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_nv-stx-plugin");
const CP007: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../plugins/cp-007-validator"
);
const NAME: &str = "nv-stx-cp-007-validator";

fn shared_target() -> PathBuf {
    Path::new(env!("CARGO_TARGET_TMPDIR")).join("plugin-cp007-e2e-target")
}

/// The tool with `args`; its exit code, stdout and stderr.
fn tool(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(BIN)
        .args(args)
        .env("CARGO_TARGET_DIR", shared_target())
        .output()
        .unwrap();
    (
        out.status.code().expect("exited with a code"),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn json(out: &str) -> Value {
    serde_json::from_str(out).unwrap_or(Value::Null)
}

#[test]
fn cp007_runs_new_dev_test_and_pack_check() {
    // harness health: cargo answers and the checked-in plugin exists; otherwise NO DATA, not a tool failure
    let ok = Command::new("cargo")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    assert!(ok, "harness: `cargo --version` does not run (NO DATA)");
    assert!(
        Path::new(CP007).join("Cargo.toml").is_file(),
        "harness: {CP007}/Cargo.toml is missing (NO DATA)"
    );

    // 1. new: the generator's manifest and descriptor for the package name are the checked-in plugin's, byte for
    //    byte (MKT §11: kept as generated), except for the two hook lines WP-D2-08 adds to the manifest right after
    //    the template's last hook: the required `object.pre-publish` gate in the `core` bundle (slice 2) and the
    //    optional `deny-read` bundle's `get.admit` (slice 4). src/main.rs is author code and has grown past the
    //    template's hooks (WP-D2-08's metadata schema), so it is no longer compared; it must still start from the
    //    template's header.
    let parent = std::env::temp_dir().join(format!("nvstx-cp007-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&parent);
    std::fs::create_dir_all(&parent).unwrap();
    let parent_s = parent.to_str().unwrap();
    let (code, _, err) = tool(&[
        "new",
        NAME,
        "--template",
        "rust-multi-hook",
        "--dir",
        parent_s,
    ]);
    assert_eq!(code, 0, "{err}");
    const HEAD_ADMIT: &str = "\"head.admit\" = { bundle = \"core\", required = true }\n";
    const PRE_PUBLISH: &str = "\"object.pre-publish\" = { bundle = \"core\", required = true }\n";
    const GET_ADMIT: &str = "\"get.admit\" = { bundle = \"deny-read\", required = false }\n";
    for f in ["nv-stx-plugin.toml", "config.schema.json"] {
        let mut generated = std::fs::read_to_string(parent.join(NAME).join(f)).unwrap();
        if f == "nv-stx-plugin.toml" {
            assert_eq!(
                generated.matches(HEAD_ADMIT).count(),
                1,
                "the template's last hook line moved: {generated}"
            );
            generated =
                generated.replace(HEAD_ADMIT, &format!("{HEAD_ADMIT}{PRE_PUBLISH}{GET_ADMIT}"));
        }
        assert_eq!(
            generated,
            std::fs::read_to_string(Path::new(CP007).join(f)).unwrap(),
            "{f} is not what `new {NAME}` generates (plus CP-007's pre-publish and get.admit hook lines)"
        );
    }
    // compared without whitespace: rustfmt breaks the `plugin!` call over lines once it lists more hooks
    let plugin_line = format!("nv_stx_plugin_sdk::plugin!(\"{NAME}\"");
    for main in [parent.join(NAME), PathBuf::from(CP007)] {
        let src = std::fs::read_to_string(main.join("src/main.rs")).unwrap();
        let tokens: String = src.split_whitespace().collect();
        assert!(
            src.contains("#![forbid(unsafe_code)]") && tokens.contains(&plugin_line),
            "{}: not a worker of package {NAME}",
            main.display()
        );
    }
    std::fs::remove_dir_all(&parent).ok();

    // 2. dev: the worker answers its gate
    let (code, out, err) = tool(&[
        "dev",
        "--dir",
        CP007,
        "--invoke",
        "put.admit",
        "--meta",
        "dataset-id=ds-7",
        "--meta",
        "classification=public",
    ]);
    let j = json(&out);
    assert_eq!(code, 0, "{err}\n{j}");
    assert_eq!(j["result"]["outcome"], "continue", "{j}");

    // 3. test: the host suite builds and passes with the workspace's lock, not a lock of the member's own
    let (code, out, err) = tool(&["test", "--dir", CP007, "--host-only"]);
    let j = json(&out);
    assert_eq!(code, 0, "{err}\n{j}");
    assert_eq!(j["outcome"], "Pass", "{j}");
    let host = &j["suites"][0];
    assert_eq!(host["assertions"]["build"], "passed", "{j}");
    // CP-007's own unit tests: 14 in main.rs (both answers of each hook) and 5 in schema.rs
    assert_eq!(host["tests_passed"], 19, "{j}");

    // 4. pack --check: the extension manifest derives, and its entry is the binary cargo builds for the package
    let (code, out, err) = tool(&["pack", "--dir", CP007, "--check"]);
    let v = json(&out);
    assert_eq!(code, 0, "{err}\n{v}");
    nv_stx_package::extension::manifest::ExtensionManifest::from_value(&v["extension"]).unwrap();
    assert_eq!(v["extension"]["hosting"]["entry"], NAME, "{v}");
    // nothing written into the checkout
    assert!(!Path::new(CP007).join("target").exists());
}

/// DENY (slice 3 review H1): a workspace member that is a git repository of its own cannot describe the workspace's
/// manifest, lock and pin it is built with, so `pack --build-only` refuses it (exit 2) before anything is built or
/// written. Paired with the aarch64 PRESERVE below, where workspace and member share one repository.
#[test]
fn deny_a_member_whose_workspace_is_outside_its_git_repository() {
    let w = std::env::temp_dir().join(format!("nvstx-cp007-own-repo-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&w);
    let m = w.join("member");
    std::fs::create_dir_all(m.join("src")).unwrap();
    let pkg = "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n";
    std::fs::write(m.join("Cargo.toml"), pkg).unwrap();
    std::fs::write(m.join("nv-stx-plugin.toml"), pkg).unwrap();
    std::fs::write(
        m.join("src/main.rs"),
        "#![forbid(unsafe_code)]\nfn main() {}\n",
    )
    .unwrap();
    std::fs::write(
        w.join("Cargo.toml"),
        "[workspace]\nmembers = [\"member\"]\n",
    )
    .unwrap();
    std::fs::write(w.join("Cargo.lock"), "version = 4\n").unwrap();
    std::fs::write(
        w.join("rust-toolchain.toml"),
        std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../rust-toolchain.toml"
        ))
        .unwrap(),
    )
    .unwrap();
    let git = |args: &[&str]| {
        Command::new("git")
            .arg("-C")
            .arg(&m)
            .args(["-c", "user.name=test", "-c", "user.email=test@invalid"])
            .args(args)
            .status()
            .is_ok_and(|s| s.success())
    };
    assert!(
        git(&["init", "-q"]) && git(&["add", "-A"]) && git(&["commit", "-q", "-m", "member"]),
        "harness: could not commit the member (NO DATA)"
    );
    let (code, out, err) = tool(&[
        "pack",
        "--dir",
        m.to_str().unwrap(),
        "--target",
        "aarch64-unknown-linux-gnu",
        "--build-only",
    ]);
    assert_eq!(code, 2, "{err}\n{out}");
    assert!(err.contains("outside its git repository"), "{err}");
    assert!(!m.join("target").exists() && !w.join("target").exists());
    std::fs::remove_dir_all(&w).ok();
}

/// Copies `from` into `to`, leaving out `target/` and `.git`.
#[cfg(target_arch = "aarch64")]
fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let name = e.file_name();
        if name == "target" || name == ".git" {
            continue;
        }
        if e.file_type().unwrap().is_dir() {
            copy_tree(&e.path(), &to.join(&name));
        } else {
            std::fs::copy(e.path(), to.join(&name)).unwrap();
        }
    }
}

/// WP-D2-01 slice 3: `pack` builds CP-007, a member of the nested `plugins/` workspace, into a self-verified aarch64
/// `.nvx` whose build record is the plugin's: the pipeline builds in the workspace (its lock, pin and `target/`), the
/// plugin's gates read the member.
///
/// The builder runner's tree is a `git archive` without `.git`, and `pack` needs a committed project (Q3). So the
/// test packs a committed copy of `plugins/`: the members' bytes unchanged except the SDK path, made absolute as
/// `new --sdk-path` writes it, so the SDK resolves inside this checkout's own workspace. It builds a real aarch64
/// artifact, so it runs only on the aarch64 builder (`offcard_build.py test --package nv-stx-plugin --test
/// cp007_new_dev_test_pack`), like `pack_build.rs`.
#[cfg(target_arch = "aarch64")]
#[test]
fn cp007_packs_an_aarch64_nvx_as_a_workspace_member() {
    let git = |dir: &Path, args: &[&str]| {
        Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(["-c", "user.name=test", "-c", "user.email=test@invalid"])
            .args(args)
            .status()
            .is_ok_and(|s| s.success())
    };
    let repo = std::fs::canonicalize(concat!(env!("CARGO_MANIFEST_DIR"), "/../..")).unwrap();
    let t = std::env::temp_dir().join(format!("nvstx-cp007-pack-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&t);
    let ws = t.join("plugins");
    copy_tree(&repo.join("plugins"), &ws);
    let sdk_rel = "path = \"../../crates/";
    let sdk_abs = format!("path = \"{}/crates/", repo.display());
    for e in std::fs::read_dir(&ws).unwrap() {
        let m = e.unwrap().path().join("Cargo.toml");
        if let Ok(text) = std::fs::read_to_string(&m) {
            std::fs::write(&m, text.replace(sdk_rel, &sdk_abs)).unwrap();
        }
    }
    assert!(
        git(&ws, &["init", "-q"])
            && git(&ws, &["add", "-A"])
            && git(&ws, &["commit", "-q", "-m", "plugins"]),
        "harness: could not commit the copy (NO DATA)"
    );
    let member = ws.join("cp-007-validator");
    let nvx = t.join("cp007.nvx");
    // see pack_build.rs: whether the pipeline can make its own netns depends on the runner's sandbox
    let nested_netns = Command::new("unshare")
        .args(["-rn", "true"])
        .status()
        .is_ok_and(|s| s.success());
    let (code, out, err) = tool(&[
        "pack",
        "--dir",
        member.to_str().unwrap(),
        "--target",
        "aarch64-unknown-linux-gnu",
        "--kernel-min",
        "6.8",
        "--memory-bytes",
        "67108864",
        "--cpu-milli",
        "500",
        "--allow-cargo-offline",
        "-j",
        "2",
        "--out",
        nvx.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{err}\n{out}");
    let s = json(&out);
    assert_eq!(s["name"], NAME, "{s}");
    assert!(nvx.is_file() && std::fs::metadata(&nvx).unwrap().len() > 0);
    let r: nv_stx_testkit::build_record::BuildRecord =
        serde_json::from_slice(&std::fs::read(s["build"]["record"].as_str().unwrap()).unwrap())
            .unwrap();
    let errors = nv_stx_testkit::build_record::build_record_errors(&r);
    if nested_netns {
        assert!(errors.is_empty(), "record errors: {errors:?}");
    } else {
        assert_eq!(
            errors,
            ["release builds need network isolation (INV-WS-29, CT-WS-17)"]
        );
    }
    assert_eq!(r.binary.elf_machine, "AArch64");
    assert!(!r.source.dirty);
    assert!(r.checks.values().all(|v| v == "pass"), "{:?}", r.checks);
    let head = Command::new("git")
        .arg("-C")
        .arg(&ws)
        .args(["rev-parse", "HEAD"])
        .output()
        .unwrap();
    assert_eq!(
        r.source.revision,
        String::from_utf8_lossy(&head.stdout).trim()
    );
    std::fs::remove_dir_all(&t).ok();
}
