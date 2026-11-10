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

// P5-3c-2: the in-process storage acceptor of the lb's session tests (nv-stx-rpc's acceptor side and SEAM-13's
// peer_binding, independent of the lb's initiator code); shared by path.
#[cfg(feature = "bed-file-identity")]
#[path = "../src/session/acceptor.rs"]
mod acceptor;

/// The storage side of a bed run: the acceptor thread on `<runtime_dir>/storage/rpc.sock`.
#[cfg(feature = "bed-file-identity")]
type Storage = std::thread::JoinHandle<acceptor::Report>;
#[cfg(not(feature = "bed-file-identity"))]
type Storage = ();

// WP-D0-16 P5-3a: the binary takes `--config <path>`, so the test gives it a valid one. P5-3c-2: after the
// configuration a bed build dials storage, so the test also serves storage's socket with an in-process acceptor that
// completes the handshake and then closes (the documented session-lost exit, 75); a production build given no
// `[identity.store]` refuses to start the client (78, S1.23). The run goes further along the real start path (configuration, admission files, the whole
// nvrpc/1 handshake) than before, and the assertion that nothing native was loaded is unchanged.
fn valid_config() -> (PathBuf, Storage) {
    let dir = std::env::temp_dir().join(format!("nvstx-ct-ffi-11-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch");
    // P5-3d-0: after the session a bed build binds lb.s3, so the test gives it a free loopback port (a harness input:
    // the default 443 needs a privilege the builder does not grant); the binary then sends READY, the acceptor closes
    // and the session is lost after READY: still 75. The port is claimed and held until this binary exits
    // (nv_stx_testkit::ports): a `:0` probe's port could go to a parallel `:0` bind or connect before the lb binds it
    let port = nv_stx_testkit::ports::claim_port()
        .unwrap_or_else(|e| panic!("harness: no port for lb.s3 (NO DATA): {e}"))
        .keep();
    #[cfg_attr(not(feature = "bed-file-identity"), allow(unused_mut))]
    let mut values = json!({
        "net": {
            "frontend": { "interface": "lo", "address": "127.0.0.1" },
            "listeners": { "lb_s3": { "port": port } }
        },
        "runtime_dir": dir.to_str().expect("utf-8")
    });
    // P5-3c-1: a bed build verifies its admission files at load (SEAM-13 §3.15a), on the system clock, so it is given
    // a complete bed issued now by the independent writers of the lb's test fixtures
    #[cfg(feature = "bed-file-identity")]
    let storage = {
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
        // P5-3c-2: storage's identity, its decision signed by the bed's member; the lb trusts storage's issuer
        let storage = acceptor::StorageId::new(&bed.member, now_ms);
        fixtures::write(&bed.dir, "ca.pem", storage.ca_pem.as_bytes(), 0o644);
        values["identity"] = bed.identity_json();
        values["topology"] = json!({ "site": "bed", "rack": "bed", "server": "ct-ffi-11" });
        let script = acceptor::Script::conformant(&storage);
        acceptor::spawn(&dir.join("storage/rpc.sock"), storage, script)
    };
    #[cfg(not(feature = "bed-file-identity"))]
    let storage = ();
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
    (path, storage)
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
    let (config, storage) = valid_config();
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
    // The expected exit is plan §0's (P5-3c-2 changed only this, from 0; P5-3d-0 leaves it): a bed build completes the
    // nvrpc/1 handshake with the in-process storage, binds lb.s3 and sends READY (unsupervised here), then storage
    // closes, so the session is lost: 75. A production build, given no `[identity.store]` here, refuses to start
    // the client: 78 (plan §5 M8, S1.23). A bed build in a user namespace that does not map this uid (the aarch64 ci
    // leg) refuses its own keys, since their owner cannot be told apart from any other: 78, fail closed, before it
    // dials. The oracle is /proc/self/uid_map, which the product does not read. The native-absence assertion below
    // holds in every case.
    let unmapped = std::fs::read_to_string("/proc/self/uid_map")
        .expect("harness: /proc/self/uid_map")
        .lines()
        .next()
        .is_none();
    let want = if cfg!(feature = "bed-file-identity") && !unmapped {
        75
    } else {
        78
    };
    assert_eq!(
        run.code,
        Some(want),
        "nv-stx-lb exit (unmapped user namespace: {unmapped})"
    );
    // A bed run that dialled: storage's side saw a complete handshake, the binary's HELLO_FINISH proof verified, so
    // the 75 is the session lost after Ready, not a session that never formed (harness: a run that never reached the
    // acceptor would be NO DATA).
    #[cfg(feature = "bed-file-identity")]
    if !unmapped {
        let r = storage.join().expect("harness: the acceptor thread");
        assert!(
            r.accepted,
            "harness: NO DATA, the binary never reached storage's socket"
        );
        assert_eq!(r.finish_verified, Some(true), "{r:?}");
        // the binary presented a clientAuth leaf, as the real storage requires (SEAM-13 INV-ID-57)
        assert_eq!(r.lb_client_auth, Some(true), "{r:?}");
    }
    #[cfg(not(feature = "bed-file-identity"))]
    let () = storage;
    assert!(
        run.native_loads().is_empty(),
        "native loads: {:?}",
        run.native_loads()
    );
}
