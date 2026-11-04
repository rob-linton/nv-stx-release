//! CT-FFI-11 (SEAM-10 §10, unit half, generic host), artifact view: the real `nv-stx-storage` binary, run to exit
//! under glibc's `LD_DEBUG=files`, loads no shim, vendor or RDMA library and `dlopen`s no admitted artifact, with or
//! without CP-015 built in. When `NVSTX_SHIM_LIB` names a built shim, its directory is put on `LD_LIBRARY_PATH`, so
//! the shim is findable and only not loaded (D35 plan-check R-G).
#![cfg(target_os = "linux")] // /proc and glibc LD_DEBUG; other workstation targets build nothing here
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr
)] // an integration-test file; SEAM-01 §3.11

mod support;

use std::path::{Path, PathBuf};

use nv_stx_testkit::native_absence::run_traced_until_ready;
use serde_json::{Map, Value, json};

/// The golden storage config, written by the independent `tools/fixture-ref/effective_config_ref.py` (D9-1a).
const GOLDEN: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/storage-config.v1.json"
);

// D36 D9-1a: the binary takes `--config <path>` and exits 0 only after a valid configuration, so the test gives it one
// (as nv-stx-lb's twin does). It then runs further along the real start path (the configuration read and validation)
// than the empty `main` it ran before; the assertions that it exits 0 and loads nothing native are unchanged.
fn valid_config() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("nvstx-ct-ffi-11-storage-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("scratch");
    // D9-1a §9: the start refuses a missing pool root (78), so the pool exists before the run
    std::fs::create_dir_all(dir.join("pool")).expect("pool root");
    #[cfg_attr(not(feature = "bed-file-identity"), allow(unused_mut))]
    let mut values = json!({
        "pools": [dir.join("pool").to_str().expect("utf-8")],
        "metadata": { "pd_endpoints": ["127.0.0.1:2379"] },
        "runtime_dir": dir.to_str().expect("utf-8")
    });
    // D9-1b: a bed build verifies its own identity before READY (SEAM-13 0.23 §3.15a): real bed files
    #[cfg(feature = "bed-file-identity")]
    {
        let bed = support::bed::Bed::new();
        let (identity, topology) = support::bed::StorageFiles::valid(&bed).write(&dir);
        values["identity"] = identity;
        values["topology"] = topology;
    }
    let mut env = Map::new();
    env.insert("schema".into(), json!(nv_stx_config::effective::SCHEMA));
    env.insert("role".into(), json!("storage"));
    env.insert("generation".into(), json!("1"));
    env.insert("release".into(), json!("00".repeat(32)));
    env.insert("preset".into(), json!("ct-ffi-11"));
    env.insert("provenance".into(), json!({}));
    env.insert("values".into(), values);
    let digest = nv_stx_config::effective::digest_of(&env).expect("digest");
    env.insert("digest".into(), json!(digest));
    let path = dir.join("storage.json");
    std::fs::write(
        &path,
        nv_stx_config::effective::canonical(&Value::Object(env)).expect("canonical"),
    )
    .expect("write config");
    path
}

fn exit_code(args: &[&str]) -> Option<i32> {
    std::process::Command::new(env!("CARGO_BIN_EXE_nv-stx-storage"))
        .args(args)
        .status()
        .expect("spawn nv-stx-storage")
        .code()
}

/// D9-1a, the release CLI end to end. The golden config's decode verdict is checked at the config layer
/// (`config::tests::the_independent_writers_golden_config_decodes`). Run through the binary it is a DENY: in a
/// production build its pool root `/srv/nv-stx/pools/p0` is absent, so the start refuses (78) before any socket; a bed
/// build refuses the file itself (78). Its PRESERVE pair is `tests/storage_start.rs` (a pool that exists: READY, then
/// exit 0 on SIGTERM). The placeholder argv the T1 launcher carried before D9-1a is a usage error (64).
#[test]
fn ct_dep_storage_cli_takes_the_golden_config() {
    // the verdict depends on the host: never run a server against a real pool path
    assert!(
        std::fs::symlink_metadata("/srv/nv-stx/pools/p0").is_err(),
        "harness: /srv/nv-stx/pools/p0 exists on this host; the golden DENY would start a server (NO DATA)"
    );
    assert_eq!(exit_code(&["--config", GOLDEN]), Some(78));
    assert_eq!(
        exit_code(&["--run-dir", "/r", "--data-dir", "/d"]),
        Some(64)
    );
    assert_eq!(exit_code(&[]), Some(64));
    // the binary refuses a config for another role (78), the golden file being the storage role's
    let lb = std::fs::read_to_string(GOLDEN)
        .expect("golden")
        .replace("\"role\":\"storage\"", "\"role\":\"lb\"");
    let dir = std::env::temp_dir().join(format!("nvstx-storage-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("scratch");
    let p = dir.join("lb-role.json");
    std::fs::write(&p, lb).expect("write");
    assert_eq!(
        exit_code(&["--config", p.to_str().expect("utf-8")]),
        Some(78)
    );
}

/// Q8 C1, the artifact half: the bed metadata source's marker bytes (CP-019 `bed_source`, `#[used]`) are in the
/// storage binary exactly when this build has `bed-config-source`: absent from the default, generic and
/// bed-file-identity-only binaries (DENY), present in a bed-config-source one (PRESERVE, so the scan is not vacuous).
#[test]
fn the_bed_source_is_in_the_binary_only_in_a_bed_config_source_build() {
    const MARKER: &[u8] = b"nvstx-bed-config-source1";
    let bytes = std::fs::read(env!("CARGO_BIN_EXE_nv-stx-storage")).expect("read the binary");
    assert!(bytes.len() > 1024, "harness: the binary is empty (NO DATA)");
    let present = bytes.windows(MARKER.len()).any(|w| w == MARKER);
    assert_eq!(
        present,
        cfg!(feature = "bed-config-source"),
        "the bed source marker in the storage binary"
    );
}

#[test]
fn ct_ffi_11_storage_artifact_loads_no_native_code() {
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
    // D9-1b: in an unmapped user namespace a bed start is refused (78) by design, before any native code could load;
    // the traced run needs READY, so it is not made there (reported, never a silent pass)
    #[cfg(feature = "bed-file-identity")]
    if support::bed::unmapped() {
        assert_eq!(
            exit_code(&["--config", config.to_str().expect("utf-8")]),
            Some(78)
        );
        eprintln!(
            "unmapped user namespace: the bed start is refused (78); the traced run was not made"
        );
        return;
    }
    // D9-1a §9: storage now serves until SIGTERM, so the run waits for READY=1, stops it and then reads the trace
    let run = run_traced_until_ready(
        Path::new(env!("CARGO_BIN_EXE_nv-stx-storage")),
        &["--config", config.to_str().expect("utf-8")],
        &[("LD_LIBRARY_PATH", &lib_path)],
        std::time::Duration::from_secs(30),
    )
    .expect("run nv-stx-storage to READY and stop it");
    assert!(
        run.harness_healthy(),
        "harness: NO DATA, LD_DEBUG reported no C library: {:?}",
        run.objects
    );
    assert!(run.success, "nv-stx-storage did not exit 0");
    assert!(
        run.native_loads().is_empty(),
        "native loads: {:?}",
        run.native_loads()
    );
}
