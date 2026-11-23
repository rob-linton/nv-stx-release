//! CT-FFI-24 (SEAM-10 INV-FFI-30; SEAM-16 INV-EXT-10, §3.6.1 V8), WP-D2-10 task 2 (S3.10 slice 2), off card: a C/C++
//! plugin-owned worker package is refused, and CP-007 (Rust, no native dependency) is admitted, by the same verifier
//! path.
//!
//! - DENY, pack: `nv-stx-plugin pack` refuses the C/C++ worker package of `tests/scenarios/ext/fixtures/c-worker`
//!   (its author manifest plus `worker.c` and `worker.cpp`), in the `--check` form and the full form, and writes no
//!   `.nvx`.
//! - DENY, verifier: since pack refuses it, the harness assembles the package itself (the plan's task 2). It takes
//!   CP-007's real self-verified `.nvx` and swaps its worker for a binary the host's own C or C++ compiler built from
//!   the fixture source, so the package differs from the admitted one in its worker alone. The real SEAM-19 verifier
//!   (`verify_stream`, development mode, node authority, the interim node ceilings: what `pack`'s self-verify and a
//!   development card run) refuses it at step 8 with `EXT_PACKAGE_REJECTED`, subcode `foreign_language_worker`:
//!   rule a for the C worker (its entrypoint has no build record, since no Rust build made one), rule b for the C++
//!   worker even with a forged build record bound to its digest (it needs a C++ runtime that no native dependency
//!   declares).
//! - ALLOW: the same verifier, under the same policy and node, admits CP-007's `.nvx`, which the real `pack` built
//!   from `plugins/cp-007-validator`, and admits the harness's re-assembly of it with its own Rust worker, so the
//!   refusals come from the swapped worker and not from the re-assembly.
//!
//! The binaries are built for the host (pack's `x86_64-unknown-linux-gnu` generic-host target on an x86_64 builder,
//! `aarch64-unknown-linux-gnu` on an aarch64 one). A missing compiler fails the test by name, never skips it. Local
//! development evidence, never a card result (SEAM-16 INV-EXT-68); the real-card half of CT-FFI-24 is WP-D2-10 task 4.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use nv_stx_package::digest::hex;
use nv_stx_package::manifest::{ArtifactKind, FileMode};
use nv_stx_package::{
    AbiBasis, AdmissionMode, ArtifactManifest, ArtifactWriter, Ceilings, DepCode,
    DeploymentProfile, DiscardSink, InstallAuthority, PlatformFacts, PrecheckPolicy, StagingSink,
    TargetTriple, VerificationPolicy, Verified, VerifyError, WriterFile, sha256, verify_stream,
    verify_target_independent,
};
use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_nv-stx-plugin");
const REPO: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/scenarios/ext/fixtures/c-worker"
);
const CP007_NAME: &str = "nv-stx-cp-007-validator";

/// The host's own pack target and its profile flags: the harness compiles natively, so the workers it builds are this
/// triple's ELF.
#[cfg(target_arch = "x86_64")]
const TARGET: (&str, &[&str]) = (
    "x86_64-unknown-linux-gnu",
    &["--deployment-profile", "generic-host"],
);
#[cfg(target_arch = "aarch64")]
const TARGET: (&str, &[&str]) = ("aarch64-unknown-linux-gnu", &[]);

/// The package flags of pack's full form (the values of `cp007_new_dev_test_pack.rs`).
const PACK_FLAGS: [&str; 6] = [
    "--kernel-min",
    "6.8",
    "--memory-bytes",
    "67108864",
    "--cpu-milli",
    "500",
];

/// A fresh scratch directory, unique to this process and `tag` (builder slots share `/tmp`).
fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nvstx-ct-ffi-24-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// The tool with `args`; its exit code, stdout and stderr.
fn tool(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(BIN).args(args).output().unwrap();
    (
        out.status.code().expect("exited with a code"),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// The fixture as an author presents it: its author manifest and its sources under their C/C++ names (checked in as
/// `*.in`, so no build of this repository compiles them and CT-WS-26 holds).
fn materialize(dir: &Path) {
    for (from, to) in [
        ("nv-stx-plugin.toml", "nv-stx-plugin.toml"),
        ("worker.c.in", "worker.c"),
        ("worker.cpp.in", "worker.cpp"),
    ] {
        std::fs::copy(Path::new(FIXTURE).join(from), dir.join(to)).unwrap_or_else(|e| {
            panic!("harness: fixture {FIXTURE}/{from} cannot be copied (NO DATA): {e}")
        });
    }
}

/// Compiles the fixture source `src` (`worker.c` or `worker.cpp`) with the first of `compilers` that runs; returns
/// the compiler and the binary. No compiler fails the test by name: CT-FFI-24 is never skipped.
fn compile(src: &str, compilers: &[&str]) -> (String, Vec<u8>) {
    let cc = compilers
        .iter()
        .find(|c| {
            Command::new(c)
                .arg("--version")
                .output()
                .is_ok_and(|o| o.status.success())
        })
        .unwrap_or_else(|| {
            panic!(
                "CT-FFI-24 harness: none of the compilers {compilers:?} runs on this host, so the {src} worker cannot \
                 be built; the test fails rather than skips (NO DATA)"
            )
        });
    let dir = scratch(&format!("cc-{src}"));
    materialize(&dir);
    let out = dir.join("worker");
    let o = Command::new(cc)
        .args(["-O2", "-o"])
        .arg(&out)
        .arg(dir.join(src))
        .output()
        .unwrap();
    assert!(
        o.status.success(),
        "CT-FFI-24 harness: {cc} could not compile {src} (NO DATA): {}",
        String::from_utf8_lossy(&o.stderr)
    );
    let bin = std::fs::read(&out).unwrap();
    assert!(
        bin.starts_with(b"\x7fELF"),
        "harness: {cc} wrote no ELF (NO DATA)"
    );
    std::fs::remove_dir_all(&dir).ok();
    ((*cc).to_owned(), bin)
}

// ------------------------------------------------------------------------------------------------------------- pack

/// DENY: pack refuses the C/C++ worker package by name, in both forms, before any build or write.
#[test]
fn ct_ffi_24_deny_pack_refuses_the_c_cxx_worker_package() {
    let p = scratch("pack");
    materialize(&p);
    let dir = p.to_str().unwrap();
    let refused = |code: i32, out: &str, err: &str| {
        // exit 2: validation_failed, the registered kind of EXT_PACKAGE_REJECTED (SEAM-20 §3.26)
        assert_eq!(code, 2, "{err}");
        assert!(
            err.contains("foreign_language_worker")
                && err.contains("worker.c,")
                && err.contains("worker.cpp")
                && err.contains("INV-EXT-10"),
            "{err}"
        );
        assert!(out.trim().is_empty(), "{out}");
    };
    let (code, out, err) = tool(&["pack", "--dir", dir, "--check"]);
    refused(code, &out, &err);
    let nvx = p.join("c-worker.nvx");
    let mut args = vec!["pack", "--dir", dir, "--target", TARGET.0];
    args.extend_from_slice(TARGET.1);
    args.extend_from_slice(&PACK_FLAGS);
    args.extend_from_slice(&["--out", nvx.to_str().unwrap()]);
    let (code, out, err) = tool(&args);
    refused(code, &out, &err);
    assert!(!nvx.exists(), "no package is written");
    assert!(!p.join("target").exists(), "nothing is built");
    std::fs::remove_dir_all(&p).ok();
}

// ------------------------------------------------------------------------------------------------------------- CP-007

/// Copies `from` into `to`, leaving out `target/` and `.git`.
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

/// CP-007's `.nvx`, built once per test binary by the real `pack` for the host target: a committed copy of the nested
/// `plugins/` workspace whose SDK paths are made absolute, as `new --sdk-path` writes them (the method of
/// `cp007_new_dev_test_pack.rs`; the runner's tree has no `.git` and pack needs a committed project, Q3). `Err` is a
/// harness failure (NO DATA), kept so the three tests that share it report it once each instead of packing three times.
fn cp007_nvx() -> &'static Result<Vec<u8>, String> {
    static NVX: OnceLock<Result<Vec<u8>, String>> = OnceLock::new();
    NVX.get_or_init(|| {
        let git = |dir: &Path, args: &[&str]| {
            Command::new("git")
                .arg("-C")
                .arg(dir)
                .args(["-c", "user.name=test", "-c", "user.email=test@invalid"])
                .args(args)
                .status()
                .is_ok_and(|s| s.success())
        };
        let repo = std::fs::canonicalize(REPO).map_err(|e| e.to_string())?;
        let t = scratch("cp007");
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
        if !(git(&ws, &["init", "-q"])
            && git(&ws, &["add", "-A"])
            && git(&ws, &["commit", "-q", "-m", "plugins"]))
        {
            return Err("harness: could not commit the plugins/ copy (NO DATA)".to_owned());
        }
        let member = ws.join("cp-007-validator");
        let nvx = t.join("cp007.nvx");
        let mut args = vec![
            "pack",
            "--dir",
            member.to_str().unwrap(),
            "--target",
            TARGET.0,
        ];
        args.extend_from_slice(TARGET.1);
        args.extend_from_slice(&PACK_FLAGS);
        args.extend_from_slice(&[
            "--allow-cargo-offline",
            "-j",
            "4",
            "--out",
            nvx.to_str().unwrap(),
        ]);
        let (code, out, err) = tool(&args);
        if code != 0 {
            return Err(format!(
                "harness: pack of CP-007 exited {code} (NO DATA)\n{err}\n{out}"
            ));
        }
        let bytes = std::fs::read(&nvx).map_err(|e| format!("{}: {e}", nvx.display()))?;
        std::fs::remove_dir_all(&t).ok();
        Ok(bytes)
    })
}

/// Keeps every streamed file's bytes, by path.
#[derive(Default)]
struct Collect {
    files: BTreeMap<String, Vec<u8>>,
    current: Option<String>,
}

impl StagingSink for Collect {
    fn begin_file(&mut self, path: &str, _size: u64) -> std::io::Result<()> {
        self.files.insert(path.to_owned(), Vec::new());
        self.current = Some(path.to_owned());
        Ok(())
    }
    fn write(&mut self, data: &[u8]) -> std::io::Result<()> {
        let cur = self.current.as_ref().expect("write inside a file");
        self.files.get_mut(cur).unwrap().extend_from_slice(data);
        Ok(())
    }
    fn end_file(&mut self) -> std::io::Result<()> {
        self.current = None;
        Ok(())
    }
}

/// The node every case is verified on: the package's declared target, as pack's self-verify uses it (a generic host
/// names its triple's host class, a BlueField a card), with the declared worker ABI installed. It depends only on
/// the target and `abi`, which no case changes, so every case meets the same node.
fn node(m: &ArtifactManifest) -> PlatformFacts {
    let t = &m.target;
    let profile = t.deployment_profile.unwrap_or_default();
    let (card, host_class) = match profile {
        DeploymentProfile::Bluefield => (
            t.cards
                .first()
                .cloned()
                .unwrap_or_else(|| "declared-target".to_owned()),
            None,
        ),
        DeploymentProfile::GenericHost => (
            String::new(),
            TargetTriple::parse(&t.triple).map(|tr| tr.generic_host_class().to_owned()),
        ),
    };
    PlatformFacts {
        deployment_profile: profile,
        host_class,
        triple: t.triple.clone(),
        cpu_features: t.cpu_features.clone(),
        glibc: t.glibc_max.clone(),
        kernel: t.kernel_min.clone(),
        card,
        installed_abis: m
            .abi
            .declared()
            .into_iter()
            .map(|(k, v)| (k.to_owned(), vec![v.to_owned()]))
            .collect(),
        ..PlatformFacts::default()
    }
}

/// The one verifier path of every case: SEAM-19 steps 2-14 in development mode, with SEAM-16 V8-V12 at step 8 under
/// node authority and the interim node ceilings, on `node`.
fn verify(bytes: &[u8], node: &PlatformFacts) -> (Result<Verified, VerifyError>, Collect) {
    let ceilings = Ceilings::interim_node().unwrap();
    let policy = VerificationPolicy {
        mode: AdmissionMode::Development {
            epoch: NonZeroU64::MIN,
        },
        trust: None,
        platform: node,
        abi_basis: AbiBasis::InstalledHost,
        staging_budget_bytes: u64::MAX,
        expected_digest: None,
        now_unix_s: None,
        install_authority: InstallAuthority::Node,
        ceilings: Some(&ceilings),
    };
    let mut sink = Collect::default();
    let r = verify_stream(bytes, &policy, &mut sink);
    (r, sink)
}

/// CP-007's `.nvx`, verified: the admitted manifest, its node and its files.
fn admitted_cp007() -> (ArtifactManifest, PlatformFacts, BTreeMap<String, Vec<u8>>) {
    let nvx = cp007_nvx().as_ref().unwrap_or_else(|e| panic!("{e}"));
    // the declared target, read by the target-independent half (steps 2-4, 9-14) before the node exists; never an
    // admission (the full verify below is)
    let pre = verify_target_independent(
        nvx.as_slice(),
        &PrecheckPolicy {
            mode: AdmissionMode::Development {
                epoch: NonZeroU64::MIN,
            },
            trust: None,
            now_unix_s: None,
            expected_digest: None,
            max_bytes: u64::MAX,
        },
        &mut DiscardSink,
    )
    .unwrap_or_else(|e| panic!("harness: CP-007's .nvx does not precheck (NO DATA): {e:?}"));
    let node = node(&pre.manifest);
    let (r, sink) = verify(nvx, &node);
    let v = r.unwrap_or_else(|e| panic!("CP-007 refused: {e:?}"));
    (v.manifest, node, sink.files)
}

/// The verdict on CP-007's package with its worker replaced by `worker`: with the build record kept and rebound to the
/// new worker's digest (`forge_record`), or with the entrypoint's build record removed. Everything else is CP-007's.
fn swapped(worker: &[u8], forge_record: bool) -> Result<(), (DepCode, u8, String)> {
    let (manifest, node, mut files) = admitted_cp007();
    let mut m = manifest.clone();
    let [entry] = m.entrypoints.as_slice() else {
        panic!("harness: CP-007 has one entrypoint (NO DATA)");
    };
    let entry = entry.clone();
    let modes: BTreeMap<String, FileMode> =
        m.files.iter().map(|f| (f.path.clone(), f.mode)).collect();
    files.insert(entry.path.clone(), worker.to_vec());
    let pos = m
        .build
        .records
        .iter()
        .position(|r| r.entrypoint == entry.name)
        .expect("harness: CP-007's entrypoint has a build record (NO DATA)");
    if forge_record {
        let path = m.build.records[pos].path.clone();
        let mut rec: Value = serde_json::from_slice(&files[&path]).unwrap();
        rec["binary"]["sha256"] = Value::String(hex(&sha256(worker)));
        rec["binary"]["size_bytes"] = Value::from(worker.len());
        files.insert(path, serde_json::to_vec(&rec).unwrap());
    } else {
        let r = m.build.records.remove(pos);
        files.remove(&r.path);
    }
    m.files.clear();
    let wf: Vec<WriterFile<'_>> = files
        .iter()
        .filter(|(p, _)| modes.contains_key(*p))
        .map(|(p, b)| WriterFile {
            path: p.clone(),
            mode: modes[p],
            source: b,
        })
        .collect();
    let w = ArtifactWriter::new(m, wf).unwrap();
    let mut bytes = Vec::new();
    w.write_to(&mut bytes, &[]).unwrap();
    match verify(&bytes, &node).0 {
        Ok(_) => Ok(()),
        Err(VerifyError::Rejected(r)) => Err((r.code, r.step(), r.detail)),
        Err(e) => panic!("no verdict: {e:?}"),
    }
}

/// Refused at step 8 with `EXT_PACKAGE_REJECTED` and `subcode`; returns the detail.
fn refused_with(verdict: Result<(), (DepCode, u8, String)>, subcode: &str) -> String {
    let (code, step, detail) = verdict.expect_err(subcode);
    assert_eq!(
        (code.as_str(), step),
        ("EXT_PACKAGE_REJECTED", 8),
        "{detail}"
    );
    assert!(
        detail.starts_with(&format!("{subcode}: ")),
        "want {subcode}, got {detail}"
    );
    detail
}

/// ALLOW: CP-007, packed by the real pack from `plugins/cp-007-validator`, is admitted: a Rust plugin whose worker is
/// bound to its build record and that declares no native dependency. The harness's re-assembly of it with its own
/// worker and record is admitted too, so the refusals below come from the swapped worker alone.
#[test]
fn ct_ffi_24_allow_cp007_rust_worker_is_admitted() {
    let (m, _, files) = admitted_cp007();
    assert_eq!(m.name, CP007_NAME);
    assert_eq!(m.artifact_kind, ArtifactKind::Plugin);
    let [entry] = m.entrypoints.as_slice() else {
        panic!("CP-007 has one entrypoint");
    };
    assert!(
        m.build.records.iter().any(|r| r.entrypoint == entry.name),
        "CP-007's worker is bound to a build record"
    );
    let ext = m.extension.as_ref().expect("a plugin carries `extension`");
    assert_eq!(
        ext.get("native_dependencies"),
        Some(&Value::Array(vec![])),
        "CP-007 declares no native dependency"
    );
    assert_eq!(swapped(&files[&entry.path], true), Ok(()));
}

/// DENY, rule a: the C worker, whose entrypoint has no build record, is a foreign-language worker.
#[test]
fn ct_ffi_24_deny_c_worker_without_a_build_record_is_a_foreign_language_worker() {
    let (_cc, bin) = compile("worker.c", &["cc", "gcc", "clang"]);
    let detail = refused_with(swapped(&bin, false), "foreign_language_worker");
    assert!(
        detail.contains("is not bound to a build record"),
        "{detail}"
    );
}

/// DENY, rule b: the C++ worker needs a C++ runtime no native dependency declares, so it is a foreign-language worker
/// even with a build record forged to bind it (development mode takes an unsigned record as written).
#[test]
fn ct_ffi_24_deny_cxx_worker_with_a_forged_record_needs_an_undeclared_cxx_runtime() {
    let (cxx, bin) = compile("worker.cpp", &["c++", "g++", "clang++"]);
    let detail = refused_with(swapped(&bin, true), "foreign_language_worker");
    assert!(
        detail.contains("needs the C++ runtime")
            && (detail.contains("libstdc++") || detail.contains("libc++")),
        "{cxx}: {detail}"
    );
}
