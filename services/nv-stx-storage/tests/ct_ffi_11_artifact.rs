//! CT-FFI-11 (SEAM-10 §10, unit half, generic host), artifact view: the real `nv-stx-storage` binary, run to exit
//! under glibc's `LD_DEBUG=files`, loads no shim, vendor or RDMA library and `dlopen`s no admitted artifact, with or
//! without CP-015 built in. When `NVSTX_SHIM_LIB` names a built shim, its directory is put on `LD_LIBRARY_PATH`, so
//! the shim is findable and only not loaded (D35 plan-check R-G).
#![cfg(target_os = "linux")] // /proc and glibc LD_DEBUG; other workstation targets build nothing here
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::path::{Path, PathBuf};

use nv_stx_testkit::native_absence::run_traced;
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
    let mut values = json!({
        "pools": [dir.join("pool").to_str().expect("utf-8")],
        "metadata": { "pd_endpoints": ["127.0.0.1:2379"] },
        "runtime_dir": dir.to_str().expect("utf-8")
    });
    if cfg!(feature = "bed-file-identity") {
        use std::os::unix::fs::PermissionsExt;
        let key = |name: &str| {
            let p = dir.join(name);
            std::fs::write(&p, b"test placeholder, not a key\n").expect("write");
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).expect("chmod");
            p.to_str().expect("utf-8").to_owned()
        };
        values["identity"] = json!({ "files": {
            "service_cert_chain": "/etc/nvstx-test/storage.pem",
            "service_key": key("service.key"),
            "trust_bundle": "/etc/nvstx-test/ca.pem",
            "metadata_cert_chain": "/etc/nvstx-test/meta.pem",
            "metadata_key": key("meta.key")
        }});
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

/// D9-1a, the release CLI end to end: the independent writer's golden config starts and stops the real binary (exit 0)
/// in a production build, and the bed build, which requires `identity.files`, refuses the same file (exit 78). The
/// placeholder argv the T1 launcher carried before D9-1a is a usage error (64).
#[test]
fn ct_dep_storage_cli_takes_the_golden_config() {
    let want = if cfg!(feature = "bed-file-identity") {
        78
    } else {
        0
    };
    assert_eq!(exit_code(&["--config", GOLDEN]), Some(want));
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
    let run = run_traced(
        Path::new(env!("CARGO_BIN_EXE_nv-stx-storage")),
        &["--config", config.to_str().expect("utf-8")],
        &[("LD_LIBRARY_PATH", &lib_path)],
    )
    .expect("spawn nv-stx-storage");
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
