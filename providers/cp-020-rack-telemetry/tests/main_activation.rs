//! The real `nv-stx-cp-020-rack-telemetry` binary under socket activation (SEAM-16 OD-EXT-36 (a), §3.19.5;
//! WP-D3-21 slice 1), as CP-023's `tests/main_activation.rs` does for its binary.
//!
//! The parent binds and listens, then starts the binary the way systemd does, as CT-EXT-87 does
//! (`crates/nv-stx-provider-sdk/tests/ct_ext_87_socket_activation.rs`): the listener as fd 3, `LISTEN_PID` = the
//! provider's own pid (`/bin/sh` sets `$$` and `exec`s, so the pid is kept), `LISTEN_FDS=1`, `LISTEN_FDNAMES=nvpv`,
//! plus the two variables the agent writes through the unit.
//! - ALLOW: the binary adopts fd 3 and a host completes the `nvpv/1` HELLO through `HostSession` (the admitted digest,
//!   the `nv-stx.telemetry.v1` family, this test's account as the expected host), then shuts the session down.
//! - DENY: without activation the binary serves nothing and exits 69 with `EXT_PROVIDER_UNAVAILABLE` on stderr; with
//!   activation but a malformed host uid it exits 78 naming the variable, never the value.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use nv_stx_extension_api::provider_channel::host::{
    FamilyRef, HostSession, ProviderExpectation, Timeouts,
};

const BIN: &str = env!("CARGO_BIN_EXE_nv-stx-cp-020-rack-telemetry");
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
    let d = std::env::temp_dir().join(format!("cp020-main-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// The binary with `listener` as fd 3 and the activation variables, and `host_uid` as the agent's uid.
fn start_activated(listener: UnixListener, host_uid: &str) -> Child {
    Command::new("/bin/sh")
        .args(["-c", SHIM])
        .arg(BIN)
        .env("LISTEN_FDS", "1")
        .env("LISTEN_FDNAMES", "nvpv")
        .env("NVSTX_PROVIDER_RELEASE_DIGEST", DIGEST_HEX)
        .env("NVSTX_PROVIDER_HOST_UID", host_uid)
        .stdin(Stdio::from(OwnedFd::from(listener)))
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
fn the_activated_binary_completes_a_hello_with_the_host() {
    let d = tmp("allow");
    let uid = std::fs::metadata(&d).unwrap().uid();
    let path = d.join("nvpv.sock");
    let child = start_activated(UnixListener::bind(&path).expect("bind"), &uid.to_string());
    let expect = ProviderExpectation {
        admitted_digest: DIGEST,
        families: vec![FamilyRef {
            id: "nv-stx.telemetry.v1".to_owned(),
            major: 1,
        }],
        peer_uid: Some(uid),
    };
    let session = HostSession::connect(&path, &expect, Timeouts::default());
    let mut child = child;
    let session = match session {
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
    assert!(session.accepts(0), "the telemetry family is negotiated");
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
fn an_activated_binary_with_a_bad_host_uid_exits_78_naming_the_variable() {
    let d = tmp("baduid");
    let path = d.join("nvpv.sock");
    let bad = "not-a-uid-7f3a";
    let out = exited(start_activated(
        UnixListener::bind(&path).expect("bind"),
        bad,
    ));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(78), "{stderr}");
    assert!(stderr.contains("NVSTX_PROVIDER_HOST_UID"), "{stderr}");
    assert!(!stderr.contains(bad), "the value leaked: {stderr}");
    let _ = std::fs::remove_dir_all(&d);
}
