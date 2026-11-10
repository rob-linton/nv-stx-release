//! The real `nv-stx-cp-006-telemetry-export` binary under socket activation (SEAM-16 OD-EXT-36 (a), §3.19.5; S4.22
//! S2a), CP-023's `tests/main_activation.rs` for CP-006.
//!
//! The parent binds and listens, then starts the binary the way systemd does, as CT-EXT-87 does
//! (`crates/nv-stx-provider-sdk/tests/ct_ext_87_socket_activation.rs`): the listener as fd 3, `LISTEN_PID` = the
//! provider's own pid (`/bin/sh` sets `$$` and `exec`s, so the pid is kept), `LISTEN_FDS=1`, `LISTEN_FDNAMES=nvpv`,
//! plus the two variables the agent writes through the unit.
//! - ALLOW: the binary adopts fd 3 and a host completes the `nvpv/1` HELLO through `HostSession`, admitting only a
//!   HELLO that lists exactly `nv-stx.telemetry-export.v1` (the admitted digest, this test's account as the agent); a
//!   DISPATCH is answered `ERR_FEATURE_PLANNED`; then the session shuts down and the binary keeps serving.
//! - DENY: without activation the binary serves nothing and exits 69 with `EXT_PROVIDER_UNAVAILABLE` on stderr; with
//!   activation but a malformed or missing environment it exits 78 naming the variable, never the value.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use nv_stx_extension_api::provider_channel::host::{
    DispatchIds, FamilyRef, HostSession, ProviderExpectation, ReconcileRef, Timeouts,
};

const BIN: &str = env!("CARGO_BIN_EXE_nv-stx-cp-006-telemetry-export");
const DIGEST_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const DIGEST: [u8; 32] = [
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
];
/// fd 3 from the parent's stdin, then `LISTEN_PID` = this shell's pid and `exec` of the binary (pid kept).
const SHIM: &str = "exec 3<&0 0</dev/null; LISTEN_PID=$$; export LISTEN_PID; exec \"$0\"";
const ACTIVATION: [&str; 3] = ["LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"];

/// A fresh directory under the system temp dir (short, so the socket path fits `sun_path`).
fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("cp006-main-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// The binary with `listener` as fd 3 and the activation variables, and `env` as the unit's environment.
fn start_activated(listener: UnixListener, env: &[(&str, &str)]) -> Child {
    let mut c = Command::new("/bin/sh");
    c.args(["-c", SHIM])
        .arg(BIN)
        .env("LISTEN_FDS", "1")
        .env("LISTEN_FDNAMES", "nvpv")
        .env_remove("NVSTX_PROVIDER_RELEASE_DIGEST")
        .env_remove("NVSTX_PROVIDER_HOST_UID");
    for (k, v) in env {
        c.env(k, v);
    }
    c.stdin(Stdio::from(OwnedFd::from(listener)))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn the provider")
}

/// Waits up to 30 s for a child that must exit by itself.
fn exited(mut child: Child) -> Output {
    let until = Instant::now() + Duration::from_secs(30);
    while child.try_wait().expect("try_wait").is_none() {
        if Instant::now() > until {
            let _ = child.kill();
            panic!("the provider did not exit");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    child.wait_with_output().expect("wait")
}

#[test]
fn the_activated_binary_completes_a_hello_and_answers_a_dispatch() {
    let d = tmp("allow");
    let uid = std::fs::metadata(&d).unwrap().uid();
    let path = d.join("nvpv.sock");
    let mut child = start_activated(
        UnixListener::bind(&path).expect("bind"),
        &[
            ("NVSTX_PROVIDER_RELEASE_DIGEST", DIGEST_HEX),
            ("NVSTX_PROVIDER_HOST_UID", &uid.to_string()),
        ],
    );
    let expect = ProviderExpectation {
        admitted_digest: DIGEST,
        families: vec![FamilyRef {
            id: "nv-stx.telemetry-export.v1".to_owned(),
            major: 1,
        }],
        peer_uid: Some(uid),
    };
    // exclusive: the HELLO must list exactly the expected family, nothing more
    let dialled = HostSession::dial(&path).expect("dial the provider");
    let handshake = HostSession::handshake_exclusive_dialled(dialled, &expect, Timeouts::default());
    let mut session = match handshake {
        Ok(s) => s,
        Err(e) => {
            let _ = child.kill();
            let out = child.wait_with_output().expect("wait");
            panic!(
                "handshake: {e:?}\nprovider stderr: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    };
    let ids = DispatchIds::new(ReconcileRef::Operation { operation_id: 6 }, [0; 32]).unwrap();
    let reply = session
        .dispatch(0, 1, b"{}", Duration::from_secs(5), &ids)
        .expect("dispatch");
    assert_eq!(reply.status, "ERR_FEATURE_PLANNED");
    session.shutdown(Duration::from_secs(5)).expect("shutdown");
    // the loop waits for the next session after SHUTDOWN: still running, so the unit's stop is a signal
    assert!(
        child.try_wait().expect("try_wait").is_none(),
        "the provider must keep serving after a session ends"
    );
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn without_activation_the_binary_exits_69_provider_unavailable() {
    let mut c = Command::new(BIN);
    for k in ACTIVATION {
        c.env_remove(k);
    }
    let out = exited(
        c.env("NVSTX_PROVIDER_RELEASE_DIGEST", DIGEST_HEX)
            .env("NVSTX_PROVIDER_HOST_UID", "1001")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn"),
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(69), "{stderr}");
    assert!(stderr.contains("EXT_PROVIDER_UNAVAILABLE"), "{stderr}");
}

#[test]
fn an_activated_binary_with_a_bad_environment_exits_78_naming_the_variable() {
    /// `(tag, the unit's environment, the variable the refusal names)`.
    type Case = (
        &'static str,
        Vec<(&'static str, &'static str)>,
        &'static str,
    );
    let bad = "not-a-uid-7f3a";
    let cases: [Case; 3] = [
        (
            "baduid",
            vec![
                ("NVSTX_PROVIDER_RELEASE_DIGEST", DIGEST_HEX),
                ("NVSTX_PROVIDER_HOST_UID", bad),
            ],
            "NVSTX_PROVIDER_HOST_UID",
        ),
        (
            "baddigest",
            vec![
                ("NVSTX_PROVIDER_RELEASE_DIGEST", bad),
                ("NVSTX_PROVIDER_HOST_UID", "1001"),
            ],
            "NVSTX_PROVIDER_RELEASE_DIGEST",
        ),
        (
            "nouid",
            vec![("NVSTX_PROVIDER_RELEASE_DIGEST", DIGEST_HEX)],
            "NVSTX_PROVIDER_HOST_UID",
        ),
    ];
    for (tag, env, variable) in cases {
        let d = tmp(tag);
        let out = exited(start_activated(
            UnixListener::bind(d.join("nvpv.sock")).expect("bind"),
            &env,
        ));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(78), "{tag}: {stderr}");
        assert!(stderr.contains(variable), "{tag}: {stderr}");
        assert!(!stderr.contains(bad), "{tag}: the value leaked: {stderr}");
        let _ = std::fs::remove_dir_all(&d);
    }
}
