//! CT-FFI-11 (SEAM-10 §10, unit half, generic host), artifact view: the real `nv-stx-lb` binary, run to exit under
//! glibc's `LD_DEBUG=files`, loads no shim, vendor or RDMA library and `dlopen`s no admitted artifact, with or without
//! CP-015 built in. When `NVSTX_SHIM_LIB` names a built shim, its directory is put on `LD_LIBRARY_PATH`, so the shim is
//! findable and only not loaded (D35 plan-check R-G).
#![cfg(target_os = "linux")] // /proc and glibc LD_DEBUG; other workstation targets build nothing here
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::path::{Path, PathBuf};

use nv_stx_testkit::native_absence::run_traced;
use serde_json::{Map, Value, json};

// The lb's bed fixtures (SEAM-13 §3.15a), written by nv-stx-identity's writers; self-contained, so shared by path.
#[cfg(feature = "bed-file-identity")]
#[path = "../src/admission/fixtures.rs"]
mod fixtures;

// WP-D0-16 P5-3a: the binary takes `--config <path>` and exits 0 only after a valid configuration, so the test gives
// it one. It then runs further along the real start path (the configuration read and validation) than the empty
// `main` it ran before, and the assertion that nothing native was loaded is unchanged.
fn valid_config() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("nvstx-ct-ffi-11-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("scratch");
    #[cfg_attr(not(feature = "bed-file-identity"), allow(unused_mut))]
    let mut values = json!({
        "net": { "frontend": { "interface": "lo", "address": "127.0.0.1" } },
        "runtime_dir": dir.to_str().expect("utf-8")
    });
    // P5-3c-1: a bed build verifies its admission files at load (SEAM-13 §3.15a), on the system clock, so it is given
    // a complete bed issued now by the independent writers of the lb's test fixtures
    #[cfg(feature = "bed-file-identity")]
    {
        #[allow(
            clippy::disallowed_methods,
            reason = "the harness issues the bed now, on the clock the binary's load check reads (SEAM-13 §3.15a)"
        )]
        let now = std::time::SystemTime::now();
        let now_ms = u64::try_from(
            now.duration_since(std::time::UNIX_EPOCH)
                .expect("harness: clock after the epoch")
                .as_millis(),
        )
        .expect("ms");
        let bed = fixtures::Bed::new(&dir.join("bed"), now_ms);
        values["identity"] = bed.identity_json();
    }
    let mut env = Map::new();
    env.insert("schema".into(), json!(nv_stx_config::effective::SCHEMA));
    env.insert("role".into(), json!("lb"));
    env.insert("generation".into(), json!("1"));
    env.insert("release".into(), json!("00".repeat(32)));
    env.insert("preset".into(), json!("ct-ffi-11"));
    env.insert("provenance".into(), json!({}));
    env.insert("values".into(), values);
    let digest = nv_stx_config::effective::digest_of(&env).expect("digest");
    env.insert("digest".into(), json!(digest));
    let path = dir.join("lb.json");
    std::fs::write(
        &path,
        nv_stx_config::effective::canonical(&Value::Object(env)).expect("canonical"),
    )
    .expect("write config");
    path
}

#[test]
fn ct_ffi_11_lb_artifact_loads_no_native_code() {
    let mut lib_path = std::env::var("LD_LIBRARY_PATH").unwrap_or_default();
    if let Ok(shim) = std::env::var("NVSTX_SHIM_LIB") {
        let dir = Path::new(&shim)
            .parent()
            .expect("NVSTX_SHIM_LIB has a directory");
        assert!(
            Path::new(&shim).is_file(),
            "harness: NVSTX_SHIM_LIB={shim} is not a file"
        );
        lib_path = format!("{}:{lib_path}", dir.display());
    }
    let config = valid_config();
    let run = run_traced(
        Path::new(env!("CARGO_BIN_EXE_nv-stx-lb")),
        &["--config", config.to_str().expect("utf-8")],
        &[("LD_LIBRARY_PATH", &lib_path)],
    )
    .expect("spawn nv-stx-lb");
    assert!(
        run.harness_healthy(),
        "harness: NO DATA, LD_DEBUG reported no C library: {:?}",
        run.objects
    );
    // A valid config exits 0. The one exception is a bed build in a user namespace that does not map this uid (the
    // aarch64 ci leg): it refuses its own keys, since their owner cannot be told apart from any other (exit 78,
    // fail closed). The oracle is /proc/self/uid_map, which the product does not read. The native-absence assertion
    // below holds in both cases.
    let unmapped = std::fs::read_to_string("/proc/self/uid_map")
        .expect("harness: /proc/self/uid_map")
        .lines()
        .next()
        .is_none();
    let want = if cfg!(feature = "bed-file-identity") && unmapped {
        78
    } else {
        0
    };
    assert_eq!(
        run.code,
        Some(want),
        "nv-stx-lb exit (unmapped user namespace: {unmapped})"
    );
    assert!(
        run.native_loads().is_empty(),
        "native loads: {:?}",
        run.native_loads()
    );
}
