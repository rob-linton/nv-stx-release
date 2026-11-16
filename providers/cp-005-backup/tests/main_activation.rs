//! The real `nv-stx-cp-005-backup` binary under socket activation (SEAM-16 OD-EXT-36 (a), §3.19.5; S4.18 B1), as
//! CP-020's `tests/main_activation.rs` does for its binary.
//!
//! The parent binds and listens, then starts the binary the way systemd starts a service with two socket units: the
//! `nvpv` listener as fd 3 and the `mgmt` listener as fd 4, `LISTEN_PID` = the provider's own pid (`/bin/sh` sets
//! `$$` and `exec`s, so the pid is kept), `LISTEN_FDS=2`, `LISTEN_FDNAMES` naming both, plus the variables the unit
//! writes. fds 3 and 4 come from the parent's stdin and stdout (std's `Command` passes no other descriptor without
//! `unsafe`).
//! - ALLOW: the binary adopts both, in either name order. The agent's account completes the exclusive management
//!   handshake on `mgmt` (only `nv-stx.mgmt-handler.v1`) and gets `ERR_FEATURE_PLANNED` for an unserved method and
//!   `ERR_MALFORMED_MESSAGE` for a route body that does not decode (S4.18 B4 step 7); the hosting service's account
//!   (nv-stx-storage) completes the `nv-stx.recovery.v1` HELLO on `nvpv`.
//! - DENY: the agent's account is refused on `nvpv` (CT-EXT-80) and the host's on `mgmt`; without activation, or with
//!   only the `nvpv` listener, the binary serves nothing and exits 69 with `EXT_PROVIDER_UNAVAILABLE`; a malformed host
//!   uid, and an agent uid equal to the host uid, exit 78 naming the variable, never the value.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use nv_stx_extension_api::provider_channel::host::{
    DispatchIds, FamilyRef, HostSession, ProviderExpectation, ReconcileRef, Timeouts,
};

const BIN: &str = env!("CARGO_BIN_EXE_nv-stx-cp-005-backup");
const DIGEST_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const DIGEST: [u8; 32] = [
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
];
/// fd 3 from the parent's stdin, then `LISTEN_PID` = this shell's pid and `exec` of the binary (pid kept).
const SHIM: &str = "exec 3<&0 0</dev/null; LISTEN_PID=$$; export LISTEN_PID; exec \"$0\"";
/// fds 3 and 4 from the parent's stdin and stdout, then as [`SHIM`].
const SHIM2: &str =
    "exec 3<&0 4>&1 0</dev/null 1>/dev/null; LISTEN_PID=$$; export LISTEN_PID; exec \"$0\"";
const ACTIVATION: [&str; 3] = ["LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"];
const RECOVERY: &str = "nv-stx.recovery.v1";
const MGMT: &str = "nv-stx.mgmt-handler.v1";

/// A fresh directory under the system temp dir (short, so the socket path fits `sun_path`).
fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("cp005-main-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// The unit's variables: the digest, the hosting service's uid and the agent's uid.
fn unit_env(c: &mut Command, host_uid: &str, agent_uid: &str) {
    c.env("NVSTX_PROVIDER_RELEASE_DIGEST", DIGEST_HEX)
        .env("NVSTX_PROVIDER_HOST_UID", host_uid)
        .env("NVSTX_PROVIDER_AGENT_UID", agent_uid);
}

/// The binary with fd 3 and fd 4, `LISTEN_FDNAMES` = `names`, and the unit's variables.
fn start_two(
    fd3: UnixListener,
    fd4: UnixListener,
    names: &str,
    host_uid: &str,
    agent_uid: &str,
) -> Child {
    let mut c = Command::new("/bin/sh");
    c.args(["-c", SHIM2])
        .arg(BIN)
        .env("LISTEN_FDS", "2")
        .env("LISTEN_FDNAMES", names);
    unit_env(&mut c, host_uid, agent_uid);
    c.stdin(Stdio::from(OwnedFd::from(fd3)))
        .stdout(Stdio::from(OwnedFd::from(fd4)))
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

fn expectation(family: &str, peer: u32) -> ProviderExpectation {
    ProviderExpectation {
        admitted_digest: DIGEST,
        families: vec![FamilyRef {
            id: family.to_owned(),
            major: 1,
        }],
        peer_uid: Some(peer),
    }
}

/// Kills the child and fails with its stderr.
fn fail(mut child: Child, what: String) -> ! {
    let _ = child.kill();
    let out = child.wait_with_output().expect("wait");
    panic!(
        "{what}\nprovider stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn stop(mut child: Child, d: &Path) {
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn the_activated_binary_serves_the_agent_on_mgmt_and_refuses_it_on_nvpv() {
    for (tag, names) in [("allow", "nvpv:mgmt"), ("allow-rev", "mgmt:nvpv")] {
        let d = tmp(tag);
        let uid = std::fs::metadata(&d).unwrap().uid();
        let (nvpv, mgmt) = (d.join("nvpv.sock"), d.join("mgmt.sock"));
        let (ln, lm) = (
            UnixListener::bind(&nvpv).unwrap(),
            UnixListener::bind(&mgmt).unwrap(),
        );
        // SHIM2 maps stdin to fd 3 and stdout to fd 4: with the names reversed, fd 3 is passed as `mgmt`
        let (l3, l4) = if names == "nvpv:mgmt" {
            (ln, lm)
        } else {
            (lm, ln)
        };
        // this test's account is the agent; the nvpv host (nv-stx-storage) is another account
        let child = start_two(
            l3,
            l4,
            names,
            &uid.wrapping_add(1).to_string(),
            &uid.to_string(),
        );
        // SEAM-16 INV-EXT-80: an account check needs a stream dialled with SO_PASSCRED
        let dialled = HostSession::dial(&mgmt).expect("connect mgmt.sock");
        let mut s = match HostSession::handshake_exclusive_dialled(
            dialled,
            &expectation(MGMT, uid),
            Timeouts::default(),
        ) {
            Ok(s) => s,
            Err(e) => fail(child, format!("{names}: mgmt handshake: {e:?}")),
        };
        assert!(s.accepts(0), "the mgmt family is negotiated");
        let ids =
            DispatchIds::new(ReconcileRef::Operation { operation_id: 3 }, [0x3C; 32]).unwrap();
        // a method other than the route (1) is not served
        let reply = s
            .dispatch(0, 2, b"{}", Duration::from_secs(5), &ids)
            .expect("dispatch");
        assert_eq!(reply.status, "ERR_FEATURE_PLANNED");
        // S4.18 B4 step 7: the route (method 1) is served now, so a body that is no DispatchRequest is malformed
        let ids =
            DispatchIds::new(ReconcileRef::Operation { operation_id: 4 }, [0x3D; 32]).unwrap();
        let reply = s
            .dispatch(0, 1, b"{}", Duration::from_secs(5), &ids)
            .expect("dispatch");
        assert_eq!(reply.status, "ERR_MALFORMED_MESSAGE");
        s.shutdown(Duration::from_secs(5)).expect("shutdown");
        // DENY: the agent's account on nvpv.sock is refused (no HELLO)
        if HostSession::connect(&nvpv, &expectation(RECOVERY, uid), Timeouts::default()).is_ok() {
            fail(
                child,
                format!("{names}: the agent's account was served on nvpv.sock"),
            );
        }
        let mut child = child;
        assert!(
            child.try_wait().expect("try_wait").is_none(),
            "{names}: still serving"
        );
        stop(child, &d);
    }
}

#[test]
fn the_activated_binary_serves_the_hosting_service_on_nvpv_and_refuses_it_on_mgmt() {
    let d = tmp("host");
    let uid = std::fs::metadata(&d).unwrap().uid();
    let (nvpv, mgmt) = (d.join("nvpv.sock"), d.join("mgmt.sock"));
    // this test's account is the nvpv host (nv-stx-storage); the agent is another account
    let child = start_two(
        UnixListener::bind(&nvpv).unwrap(),
        UnixListener::bind(&mgmt).unwrap(),
        "nvpv:mgmt",
        &uid.to_string(),
        &uid.wrapping_add(1).to_string(),
    );
    let session =
        match HostSession::connect(&nvpv, &expectation(RECOVERY, uid), Timeouts::default()) {
            Ok(s) => s,
            Err(e) => fail(child, format!("nvpv handshake: {e:?}")),
        };
    assert!(session.accepts(0), "the recovery family is negotiated");
    session.shutdown(Duration::from_secs(5)).expect("shutdown");
    // DENY: the host's account on mgmt.sock is refused
    let dialled = HostSession::dial(&mgmt).unwrap();
    if HostSession::handshake_exclusive_dialled(
        dialled,
        &expectation(MGMT, uid),
        Timeouts::default(),
    )
    .is_ok()
    {
        fail(
            child,
            "the host's account was served on mgmt.sock".to_owned(),
        );
    }
    let mut child = child;
    assert!(child.try_wait().expect("try_wait").is_none());
    stop(child, &d);
}

#[test]
fn without_activation_or_without_the_mgmt_listener_the_binary_exits_69() {
    let mut c = Command::new(BIN);
    for k in ACTIVATION {
        c.env_remove(k);
    }
    unit_env(&mut c, "1001", "1002");
    let out = exited(
        c.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn"),
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(69), "{stderr}");
    assert!(stderr.contains("EXT_PROVIDER_UNAVAILABLE"), "{stderr}");
    // only `nvpv` passed: CP-005 declares the mgmt family, so its management socket is required
    let d = tmp("nomgmt");
    let mut c = Command::new("/bin/sh");
    c.args(["-c", SHIM])
        .arg(BIN)
        .env("LISTEN_FDS", "1")
        .env("LISTEN_FDNAMES", "nvpv");
    unit_env(&mut c, "1001", "1002");
    let out = exited(
        c.stdin(Stdio::from(OwnedFd::from(
            UnixListener::bind(d.join("nvpv.sock")).unwrap(),
        )))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn"),
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(69), "{stderr}");
    assert!(stderr.contains("EXT_PROVIDER_UNAVAILABLE"), "{stderr}");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn an_activated_binary_with_a_bad_uid_or_one_account_for_both_exits_78() {
    for (tag, host, agent, var, value) in [
        (
            "baduid",
            "not-a-uid-7f3a",
            "1002",
            "NVSTX_PROVIDER_HOST_UID",
            "not-a-uid-7f3a",
        ),
        (
            "sameuid",
            "4242",
            "4242",
            "NVSTX_PROVIDER_AGENT_UID",
            "4242",
        ),
    ] {
        let d = tmp(tag);
        let out = exited(start_two(
            UnixListener::bind(d.join("nvpv.sock")).unwrap(),
            UnixListener::bind(d.join("mgmt.sock")).unwrap(),
            "nvpv:mgmt",
            host,
            agent,
        ));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(78), "{stderr}");
        assert!(stderr.contains(var), "{stderr}");
        assert!(!stderr.contains(value), "the value leaked: {stderr}");
        let _ = std::fs::remove_dir_all(&d);
    }
}
