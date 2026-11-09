//! Socket activation across a real process boundary (SEAM-16 OD-EXT-36 (a); `nv_stx_provider_sdk::activation`).
//!
//! The parent binds and listens, then starts this test binary as the provider the way systemd does: the listener as
//! fd 3, `LISTEN_PID` = the provider's own pid (`/bin/sh` sets `$$` and `exec`s, so the pid is kept),
//! `LISTEN_FDS=1`, `LISTEN_FDNAMES=nvpv`.
//! - ALLOW: the provider adopts fd 3 (close-on-exec, the variables consumed) and serves a nvpv HELLO, a dispatch
//!   and a shutdown to the parent's `HostSession`.
//! - DENY: with `LISTEN_PID` naming another process the provider adopts nothing (`OtherProcess`). The other refusals
//!   (fd count, name, socket type, family, listening) are the unit tests in `activation.rs`.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::os::fd::OwnedFd;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

use nv_stx_extension_api::provider_channel::host::{
    DispatchIds, FamilyRef, HostSession, ProviderExpectation, ReconcileRef, Timeouts,
};
use nv_stx_provider_sdk::activation::{self, ActivationError};
use nv_stx_provider_sdk::nvpv::{ProviderHello, ServeEnd, serve};

const DIGEST: [u8; 32] = [9; 32];
const ECHO: &str = "nv-stx.test.echo.v1";
const MODE_ENV: &str = "NVPV_TEST_ACTIVATED";
/// fd 3 from the parent's stdin, then `LISTEN_PID` (the override, else this pid) and `exec` of the test binary.
const SHIM: &str = "exec 3<&0 0</dev/null; LISTEN_PID=${NVPV_TEST_LISTEN_PID:-$$}; export LISTEN_PID; exec \"$0\" \"$@\"";

fn socket_path(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!("nvpv-act-{}-{tag}.sock", std::process::id()))
}

fn hello() -> ProviderHello {
    ProviderHello {
        release_digest: DIGEST,
        families: vec![(ECHO.to_owned(), 1, 0)],
        service_identity_ref: "svc:test-echo".into(),
    }
}

fn echo(_family: u16, _method: u16, body: &[u8]) -> Result<Vec<u8>, &'static str> {
    Ok(body.to_vec())
}

/// The provider half: runs only when re-executed with `NVPV_TEST_ACTIVATED`.
#[test]
fn activated_provider_entry() {
    let Ok(mode) = std::env::var(MODE_ENV) else {
        return;
    };
    match mode.as_str() {
        "serve" => {
            let l = activation::listener("nvpv").expect("adopt fd 3");
            let flags = rustix::io::fcntl_getfd(&l).expect("F_GETFD");
            assert!(
                flags.contains(rustix::io::FdFlags::CLOEXEC),
                "fd 3 is still inheritable"
            );
            assert!(
                std::env::var("LISTEN_FDS").is_err(),
                "LISTEN_FDS was not consumed"
            );
            assert_eq!(
                activation::listener("nvpv").unwrap_err(),
                ActivationError::NotActivated,
                "a second adoption must find nothing"
            );
            let (mut s, _) = l.accept().expect("accept");
            let end = serve(&mut s, &hello(), None, echo).expect("serve");
            assert_eq!(end, ServeEnd::Shutdown);
        }
        "other-pid" => {
            assert_eq!(
                activation::listener("nvpv").unwrap_err(),
                ActivationError::OtherProcess
            );
        }
        m => panic!("unknown mode {m}"),
    }
}

/// Starts the provider with `listener` as its fd 3; `listen_pid` overrides `LISTEN_PID`.
fn start(listener: UnixListener, mode: &str, listen_pid: Option<&str>) -> std::process::Child {
    let mut c = Command::new("/bin/sh");
    c.args(["-c", SHIM])
        .arg(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "activated_provider_entry",
            "--test-threads=1",
            "--nocapture",
        ])
        .env(MODE_ENV, mode)
        .env("LISTEN_FDS", "1")
        .env("LISTEN_FDNAMES", "nvpv")
        .env_remove("NVPV_TEST_LISTEN_PID")
        .stdin(Stdio::from(OwnedFd::from(listener)))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(p) = listen_pid {
        c.env("NVPV_TEST_LISTEN_PID", p);
    }
    c.spawn().expect("spawn the provider")
}

/// The child ran exactly the provider entry and it passed (a filtered-out run would also exit 0).
fn assert_entry_passed(child: std::process::Child) {
    let out = child.wait_with_output().expect("wait");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("1 passed"),
        "provider: {:?}\n{stdout}\n{}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn ct_ext_87_a_socket_activated_provider_serves_nvpv_on_fd_3() {
    let path = socket_path("serve");
    let _ = std::fs::remove_file(&path);
    let child = start(UnixListener::bind(&path).expect("bind"), "serve", None);
    let expect = ProviderExpectation {
        admitted_digest: DIGEST,
        families: vec![FamilyRef {
            id: ECHO.to_owned(),
            major: 1,
        }],
        // ALLOW: the parent made the listener, so SO_PEERCRED would name the parent; the HELLO's
        // SCM_CREDENTIALS name the provider that actually serves
        peer_uid: Some(rustix::process::getuid().as_raw()),
    };
    let mut s = HostSession::connect(&path, &expect, Timeouts::default()).expect("handshake");
    assert_eq!(
        s.peer_pid(),
        Some(child.id()),
        "the account check names the serving provider"
    );
    let ids = DispatchIds::new(
        ReconcileRef::Operation {
            operation_id: 0x2222_2222_2222_2222_2222_2222_2222_2222,
        },
        [0; 32],
    )
    .expect("ids");
    let r = s
        .dispatch(0, 1, b"activated", Duration::from_secs(5), &ids)
        .expect("dispatch");
    assert_eq!(r.body, b"activated");
    s.shutdown(Duration::from_secs(5)).expect("shutdown");
    assert_entry_passed(child);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn ct_ext_87_a_listener_meant_for_another_process_is_not_adopted() {
    let path = socket_path("other");
    let _ = std::fs::remove_file(&path);
    let parent = std::process::id().to_string();
    let child = start(
        UnixListener::bind(&path).expect("bind"),
        "other-pid",
        Some(&parent),
    );
    assert_entry_passed(child);
    let _ = std::fs::remove_file(&path);
}
