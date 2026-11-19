//! WP-D1-06 task 4 slice 2b: `pack --dir <project> --target <t> --build-only` through the built binary. Exit numbers
//! are literals from SEAM-20 §3.26 (2 invalid, 9 unsupported), not values computed by the code under test.
//!
//! The DENY halves run on every host. The PRESERVE half builds a real aarch64 artifact, which needs a native aarch64
//! host (this workstation has no aarch64 C toolchain or linker), so it is compiled only for aarch64 and runs on the
//! builder: `offcard_build.py test --package nv-stx-plugin --test pack_build` (network off). Its run id is the
//! evidence; an x86_64 run of this file proves only the refusals.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

const BIN: &str = env!("CARGO_BIN_EXE_nv-stx-plugin");
const SDK: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/nv-stx-plugin-sdk"
);
const AARCH64: &str = "aarch64-unknown-linux-gnu";

static SEQ: AtomicU32 = AtomicU32::new(0);

fn git(dir: &Path, args: &[&str]) -> bool {
    Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .status()
        .is_ok_and(|s| s.success())
}

/// A fresh, committed project `pk-<tag>` (`new --sdk-path` locks it against this checkout and makes the first
/// commit). Harness health: `cargo` and `git` answer and the project ends committed; if `new` could not commit for
/// want of a git identity (it never invents one), the harness commits with a test identity. A failure here is the
/// harness (NO DATA), not the tool.
fn scaffold(tag: &str) -> PathBuf {
    let ok = |c: &str| {
        Command::new(c)
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
    };
    assert!(
        ok("cargo") && ok("git"),
        "harness: cargo or git missing (NO DATA)"
    );
    let parent = std::env::temp_dir().join(format!(
        "nvstx-pack-build-{tag}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&parent);
    std::fs::create_dir_all(&parent).unwrap();
    let name = format!("pk-{tag}");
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
    let p = parent.join(name);
    assert!(p.join(".git").is_dir(), "new did not make a git repository");
    if !git(&p, &["rev-parse", "--verify", "HEAD"]) {
        assert!(
            git(
                &p,
                &[
                    "-c",
                    "user.name=test",
                    "-c",
                    "user.email=test@invalid",
                    "commit",
                    "-q",
                    "-m",
                    "first"
                ]
            ),
            "harness: could not commit the scaffold (NO DATA)"
        );
    }
    p
}

/// Runs `pack --dir <project> …`; returns (exit code, stdout, stderr).
fn pack(project: &Path, extra: &[&str]) -> (i32, String, String) {
    let out = Command::new(BIN)
        .arg("pack")
        .arg("--dir")
        .arg(project)
        .args(extra)
        .output()
        .unwrap();
    (
        out.status.code().expect("exited with a code"),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn no_dist(project: &Path) -> bool {
    !project.join("target/dist").exists()
}

fn cleanup(project: &Path) {
    std::fs::remove_dir_all(project.parent().unwrap()).unwrap();
}

#[test]
fn new_commits_the_scaffold_with_target_ignored() {
    let p = scaffold("new");
    assert_eq!(
        std::fs::read_to_string(p.join(".gitignore")).unwrap(),
        "/target/\n"
    );
    // the committed scaffold is clean: nothing uncommitted or untracked
    let st = Command::new("git")
        .arg("-C")
        .arg(&p)
        .args(["status", "--porcelain"])
        .output()
        .unwrap();
    assert!(
        st.stdout.is_empty(),
        "{}",
        String::from_utf8_lossy(&st.stdout)
    );
    cleanup(&p);
}

#[test]
fn q6_a_missing_target_is_usage_and_x86_64_for_a_card_is_unsupported() {
    let p = scaffold("q6");
    let (code, _, err) = pack(&p, &["--build-only"]);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("--target"), "{err}");
    let (code, _, err) = pack(
        &p,
        &["--target", "x86_64-unknown-linux-gnu", "--build-only"],
    );
    assert_eq!(code, 9, "{err}");
    // x86_64 is a generic-host target only (D35 item 2): without the profile it stays refused, before any build
    assert!(err.contains("generic-host"), "{err}");
    assert!(no_dist(&p));
    cleanup(&p);
}

#[test]
fn q3_uncommitted_and_untracked_files_are_refused() {
    let p = scaffold("q3");
    std::fs::write(p.join("src/extra.rs"), "pub fn x() {}\n").unwrap();
    let (code, _, err) = pack(&p, &["--target", AARCH64, "--build-only"]);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("untracked"), "{err}");
    std::fs::remove_file(p.join("src/extra.rs")).unwrap();
    let main = p.join("src/main.rs");
    let mut s = std::fs::read_to_string(&main).unwrap();
    s.push_str("\n// edited\n");
    std::fs::write(&main, s).unwrap();
    let (code, _, err) = pack(&p, &["--target", AARCH64, "--build-only"]);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("commit or stash"), "{err}");
    assert!(no_dist(&p));
    cleanup(&p);
}

#[test]
fn q4_a_cargo_toml_version_that_differs_is_refused() {
    let p = scaffold("q4");
    let c = p.join("Cargo.toml");
    let s = std::fs::read_to_string(&c).unwrap().replacen(
        "version = \"0.1.0\"",
        "version = \"0.1.1\"",
        1,
    );
    std::fs::write(&c, s).unwrap();
    assert!(git(
        &p,
        &[
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@invalid",
            "commit",
            "-qam",
            "bump"
        ]
    ));
    let (code, _, err) = pack(&p, &["--target", AARCH64, "--build-only"]);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("authoritative"), "{err}");
    assert!(no_dist(&p));
    cleanup(&p);
}

/// PRESERVE: a committed project builds through the one pipeline into a valid `card` build record whose `checks` are
/// exactly the plugin's declared gates and whose revision is the project's HEAD.
#[cfg(target_arch = "aarch64")]
#[test]
fn preserve_a_committed_project_builds_a_recorded_aarch64_artifact() {
    let p = scaffold("ok");
    // This test runs inside the builder runner's `test` sandbox, network off already. Whether the pipeline can make
    // its own netns there depends on that sandbox, so the test asks the kernel itself (an oracle independent of the
    // pipeline's `netns_available`):
    // - unmapped user namespace (the runner before 4 November 2026): a further `unshare -rn` is refused (measured
    //   1 Nov 2026, build 20261101T193139Z-845da25ddb20: "unshare: Operation not permitted"). The build runs with
    //   `--allow-cargo-offline`, and the record breaks exactly one rule, the one that sandbox forces: a release record
    //   without the pipeline's own netns (INV-WS-29);
    // - the builder's uid mapped (the runner since 4 November 2026, measured on the aarch64 builder: a nested
    //   `unshare -rn true` succeeds): the pipeline isolates the build itself, and the record is clean, `offline`.
    let nested_netns = std::process::Command::new("unshare")
        .args(["-rn", "true"])
        .status()
        .is_ok_and(|s| s.success());
    let (code, out, err) = pack(
        &p,
        &[
            "--target",
            AARCH64,
            "--build-only",
            "--allow-cargo-offline",
            "-j",
            "2",
        ],
    );
    assert_eq!(code, 0, "{err}");
    let summary: serde_json::Value = serde_json::from_str(&out)
        .unwrap_or_else(|e| panic!("stdout is not one JSON summary ({e}): {out:?}"));
    let record_path = PathBuf::from(summary["record"].as_str().unwrap());
    let r: nv_stx_testkit::build_record::BuildRecord =
        serde_json::from_slice(&std::fs::read(&record_path).unwrap()).unwrap();
    let errors = nv_stx_testkit::build_record::build_record_errors(&r);
    if nested_netns {
        assert!(errors.is_empty(), "record errors: {errors:?}");
        assert_eq!(r.builder.network, "offline");
    } else {
        assert_eq!(
            errors,
            ["release builds need network isolation (INV-WS-29, CT-WS-17)"],
            "record errors"
        );
        assert_eq!(r.builder.network, "cargo-offline");
    }
    assert_eq!(r.builder.kind, "native-aarch64");
    assert_eq!(r.artifact_class, "card");
    assert_eq!(r.target, AARCH64);
    assert_eq!(r.binary.elf_machine, "AArch64");
    assert!(!r.source.dirty);
    let head = Command::new("git")
        .arg("-C")
        .arg(&p)
        .args(["rev-parse", "HEAD"])
        .output()
        .unwrap();
    assert_eq!(
        r.source.revision,
        String::from_utf8_lossy(&head.stdout).trim()
    );
    let mut keys: Vec<&str> = r.checks.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "elf",
            "forbid-unsafe",
            "release-feature-audit",
            "sdk-only",
            "toolchain-pin",
            "unsafe-inventory"
        ]
    );
    assert!(r.checks.values().all(|v| v == "pass"));
    cleanup(&p);
}

/// DENY (#294 review R1): a gitignored source reached by a committed `mod` passes `git status`, but the build's
/// dep-info shows it was compiled, so no record is kept. Paired with the PRESERVE test above (same build path).
#[cfg(target_arch = "aarch64")]
#[test]
fn deny_a_gitignored_source_that_the_build_compiles() {
    let p = scaffold("ign");
    // `generated`, not `gen`: `gen` is a reserved keyword in Rust 2024, and the first builder run of this test
    // (20261101T215607Z-b4d3b63e9d82) failed to compile instead of reaching the dep-info check
    std::fs::write(p.join("src/generated.rs"), "pub fn generated() {}\n").unwrap();
    let main = p.join("src/main.rs");
    let mut s = std::fs::read_to_string(&main).unwrap();
    s.push_str("\n#[allow(dead_code)]\nmod generated;\n");
    std::fs::write(&main, s).unwrap();
    let ig = p.join(".gitignore");
    let mut g = std::fs::read_to_string(&ig).unwrap();
    g.push_str("/src/generated.rs\n");
    std::fs::write(&ig, g).unwrap();
    let commit = |msg: &str| {
        assert!(git(
            &p,
            &[
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@invalid",
                "commit",
                "-qam",
                msg
            ]
        ));
    };
    commit("ignored generated.rs");
    // harness: git status is clean, so only the dep-info oracle can catch it
    let st = Command::new("git")
        .arg("-C")
        .arg(&p)
        .args(["status", "--porcelain"])
        .output()
        .unwrap();
    assert!(
        st.stdout.is_empty(),
        "harness: {}",
        String::from_utf8_lossy(&st.stdout)
    );
    let (code, _, err) = pack(
        &p,
        &[
            "--target",
            AARCH64,
            "--build-only",
            "--allow-cargo-offline",
            "-j",
            "2",
        ],
    );
    assert_eq!(code, 2, "{err}");
    // the refusal is R1/R4's, after a successful compile, never a compile failure
    assert!(!err.contains("did not compile"), "{err}");
    assert!(
        err.contains("src/generated.rs") && err.contains("nothing describes it"),
        "{err}"
    );
    let dist = p.join("target/dist").join(AARCH64).join("pk-ign");
    assert!(!dist.exists());
    // PRESERVE: the same project with the file tracked (force-added past .gitignore) builds a record
    assert!(git(&p, &["add", "-f", "src/generated.rs"]));
    commit("track generated.rs");
    let (code, _, err) = pack(
        &p,
        &[
            "--target",
            AARCH64,
            "--build-only",
            "--allow-cargo-offline",
            "-j",
            "2",
        ],
    );
    assert_eq!(code, 0, "{err}");
    assert!(dist.join("build-record.v1.json").is_file());
    cleanup(&p);
}

const PACK_FLAGS: [&str; 6] = [
    "--kernel-min",
    "6.8",
    "--memory-bytes",
    "67108864",
    "--cpu-milli",
    "100",
];

fn no_nvx(project: &Path) -> bool {
    let d = project.join("target/dist").join(AARCH64);
    !std::fs::read_dir(&d).is_ok_and(|it| {
        it.flatten()
            .any(|e| e.file_name().to_string_lossy().contains(".nvx"))
    })
}

/// Slice 3 DENY, every host: the full form keeps Q6 (x86_64 for a card unsupported, a missing target is usage) and refuses
/// package flags with `--build-only` and `--check` with `--build-only`, all before any build or write.
#[test]
fn pack_refuses_bad_forms_before_any_build_or_write() {
    let p = scaffold("s3deny");
    let (code, _, err) = pack(
        &p,
        &[&["--target", "x86_64-unknown-linux-gnu"][..], &PACK_FLAGS].concat(),
    );
    assert_eq!(code, 9, "{err}");
    let (code, _, err) = pack(&p, &PACK_FLAGS);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("--target"), "{err}");
    let (code, _, err) = pack(
        &p,
        &["--target", AARCH64, "--build-only", "--out", "/tmp/x.nvx"],
    );
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("--build-only writes no package"), "{err}");
    let (code, _, err) = pack(&p, &["--check", "--build-only"]);
    assert_eq!(code, 2, "{err}");
    // the full form without the resource flags is usage, before any build
    let (code, _, err) = pack(&p, &["--target", AARCH64]);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("--kernel-min"), "{err}");
    assert!(no_dist(&p) && no_nvx(&p));
    cleanup(&p);
}

/// Slice 3 on the builder: a committed project checks, builds and assembles, and the self-verify passes every step,
/// step 8's SEAM-16 V8-V12 included (node authority, the interim node ceilings), so the `.nvx` and its sidecar are
/// written (exit 0), publisher `dev-local`.
#[cfg(target_arch = "aarch64")]
#[test]
fn preserve_a_committed_project_packs_and_writes_the_nvx() {
    let p = scaffold("s3ok");
    let (code, _, err) = pack(
        &p,
        &[
            &["--target", AARCH64, "--allow-cargo-offline", "-j", "2"][..],
            &PACK_FLAGS,
        ]
        .concat(),
    );
    assert_eq!(code, 0, "{err}");
    let dist = p.join("target/dist").join(AARCH64);
    assert!(
        dist.join("pk-s3ok").join("build-record.v1.json").is_file(),
        "the build ran"
    );
    let nvx = dist.join("pk-s3ok.nvx");
    assert!(
        nvx.is_file() && !no_nvx(&p),
        "the self-verified package is written"
    );
    let sidecar: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dist.join("pk-s3ok.nvx.json")).unwrap()).unwrap();
    assert_eq!(sidecar["publisher"], "dev-local", "{sidecar}");
    assert_eq!(sidecar["signature_status"], "not_required_development");
    cleanup(&p);
}
