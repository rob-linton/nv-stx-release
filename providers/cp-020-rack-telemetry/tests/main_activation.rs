//! The real `nv-stx-cp-020-rack-telemetry` binary under socket activation (SEAM-16 OD-EXT-36 (a), §3.19.5;
//! WP-D3-21 slice 1), as CP-023's `tests/main_activation.rs` does for its binary.
//!
//! The parent binds and listens, then starts the binary the way systemd does, as CT-EXT-87 does
//! (`crates/nv-stx-provider-sdk/tests/ct_ext_87_socket_activation.rs`): the listener as fd 3, `LISTEN_PID` = the
//! provider's own pid (`/bin/sh` sets `$$` and `exec`s, so the pid is kept), `LISTEN_FDS=1`, `LISTEN_FDNAMES=nvpv`,
//! plus the two variables the agent writes through the unit.
//! - ALLOW: the binary adopts fd 3 and a host completes the `nvpv/1` HELLO through `HostSession` (the admitted digest,
//!   the `nv-stx.telemetry.v1` family, this test's account as the expected host), then shuts the session down.
//! - Slice 2, S1: through the same host session, a resume of a ring larger than the host's `max_body` answers `""`
//!   one page at a time, `more` walking the rest.
//! - DENY: without activation the binary serves nothing and exits 69 with `EXT_PROVIDER_UNAVAILABLE` on stderr; with
//!   activation but a malformed host uid it exits 78 naming the variable, never the value.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

mod common;

use common::{C1, scope_a, wide};
use nv_stx_extension_api::provider_channel::host::{
    DispatchIds, FamilyRef, HostSession, ProviderExpectation, ReconcileRef, Timeouts,
};
use nv_stx_types::id::{NamespaceId, TenantId};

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

/// Slice 2, ruling S1, end to end: the real binary under the real host. Three 1024-edge views (about 120 KiB each)
/// are more than the host's `max_body` (`DEFAULT_MAX_BODY`, 256 KiB) in one reply, and the provider SDK answers a
/// reply over it with `ERR_LIMIT_EXCEEDED`. Every resume of a valid cursor must still answer `""`, one page at a time.
#[test]
fn the_activated_binary_pages_a_resume_within_the_hosts_max_body() {
    let d = tmp("paging");
    let uid = std::fs::metadata(&d).unwrap().uid();
    let path = d.join("nvpv.sock");
    let mut child = start_activated(UnixListener::bind(&path).expect("bind"), &uid.to_string());
    let expect = ProviderExpectation {
        admitted_digest: DIGEST,
        families: vec![FamilyRef {
            id: "nv-stx.telemetry.v1".to_owned(),
            major: 1,
        }],
        peer_uid: Some(uid),
    };
    let mut session = match HostSession::connect(&path, &expect, Timeouts::default()) {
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
    let mut op = 0u128;
    let mut call = |session: &mut HostSession, method: u16, body: &[u8]| {
        op += 1;
        let ids = DispatchIds::new(ReconcileRef::Operation { operation_id: op }, [0x3c; 32])
            .expect("ids");
        session
            .dispatch(0, method, body, Duration::from_secs(10), &ids)
            .expect("dispatch")
    };
    let a = scope_a();
    // the first checkpoint anchors interval 1 at its arrival; 2 and 3 arrive early, which is on time
    for k in 1..=3u64 {
        let r = call(&mut session, 1, &wide(C1, k, &a, 1024));
        assert_eq!((r.status.as_str(), r.body.len()), ("", 0), "checkpoint {k}");
    }
    // interval 3 closes 2.4 s after the anchor
    std::thread::sleep(Duration::from_millis(3_000));
    let text = |id: [u8; 16], tenant: bool| {
        if tenant {
            TenantId::from_bytes(id).unwrap().to_text()
        } else {
            NamespaceId::from_bytes(id).unwrap().to_text()
        }
    };
    let mut cursor: Option<String> = None;
    let mut got: Vec<String> = Vec::new();
    let mut pages = 0;
    loop {
        let body = serde_json::to_vec(&serde_json::json!({
            "tenant": text(a.tenant, true),
            "namespace": text(a.namespace, false),
            "cursor": cursor,
        }))
        .unwrap();
        let r = call(&mut session, 2, &body);
        pages += 1;
        assert_eq!(
            r.status, "",
            "page {pages}: a valid cursor never gets a limit status"
        );
        let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(v["outcome"], "resumed", "page {pages}");
        got.extend(
            v["entries"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| e["seq"].as_str().unwrap().to_owned()),
        );
        if v["more"] == serde_json::Value::Bool(false) {
            break;
        }
        assert_eq!(v["more"], serde_json::Value::Bool(true), "page {pages}");
        cursor = Some(v["next_cursor"].as_str().unwrap().to_owned());
        assert!(pages < 10, "paging must end");
    }
    assert!(pages >= 2, "three 1024-edge views span pages ({pages})");
    assert_eq!(got, ["1", "2", "3"]);
    session.shutdown(Duration::from_secs(5)).expect("shutdown");
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&d);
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
