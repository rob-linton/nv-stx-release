//! The real `nv-stx-cp-020-rack-telemetry` binary under socket activation (SEAM-16 OD-EXT-36 (a), §3.19.5;
//! WP-D3-21 slices 1 and 3), as CP-023's `tests/main_activation.rs` does for its binary.
//!
//! The parent binds and listens, then starts the binary the way systemd starts a service with two socket units, as
//! CT-EXT-87 does (`crates/nv-stx-provider-sdk/tests/ct_ext_87_socket_activation.rs`): the `nvpv` listener as fd 3
//! and the `mgmt` listener as fd 4, `LISTEN_PID` = the provider's own pid (`/bin/sh` sets `$$` and `exec`s, so the
//! pid is kept), `LISTEN_FDS=2`, `LISTEN_FDNAMES` naming both, plus the variables the unit writes. fds 3 and 4 come
//! from the parent's stdin and stdout (std's `Command` passes no other descriptor without `unsafe`).
//! - ALLOW: the binary adopts both. The agent's account completes the exclusive management handshake on `mgmt`
//!   (only `nv-stx.mgmt-handler.v1`) and gets `ERR_FEATURE_PLANNED` for a dispatch; the hosting service's account
//!   completes the `nv-stx.telemetry.v1` HELLO on `nvpv`. The passed order of the names does not matter.
//! - Slice 2, S1: through the hosting service's session on `nvpv`, a resume of a ring larger than the host's
//!   `max_body` answers `""` one page at a time, `more` walking the rest.
//! - DENY: the agent's account is refused on `nvpv` (the agent is never the nvpv host, CT-EXT-80); without
//!   activation, or with only the `nvpv` listener, the binary serves nothing and exits 69 with
//!   `EXT_PROVIDER_UNAVAILABLE`; a malformed host uid, and an agent uid equal to the host uid, exit 78 naming the
//!   variable, never the value.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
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
/// fds 3 and 4 from the parent's stdin and stdout, then as [`SHIM`].
const SHIM2: &str =
    "exec 3<&0 4>&1 0</dev/null 1>/dev/null; LISTEN_PID=$$; export LISTEN_PID; exec \"$0\"";
const ACTIVATION: [&str; 3] = ["LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"];

/// A fresh directory under the system temp dir (short, so the socket path fits `sun_path`).
fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("cp020-main-{tag}-{}", std::process::id()));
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

/// The binary with `nvpv` as fd 3, `mgmt` as fd 4, `LISTEN_FDNAMES` = `names`, and the unit's variables.
fn start_two(
    nvpv: UnixListener,
    mgmt: UnixListener,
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
    c.stdin(Stdio::from(OwnedFd::from(nvpv)))
        .stdout(Stdio::from(OwnedFd::from(mgmt)))
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn the provider")
}

/// The binary with only `nvpv` as fd 3 (`LISTEN_FDS=1`): no management socket unit.
fn start_nvpv_only(nvpv: UnixListener, host_uid: &str, agent_uid: &str) -> Child {
    let mut c = Command::new("/bin/sh");
    c.args(["-c", SHIM])
        .arg(BIN)
        .env("LISTEN_FDS", "1")
        .env("LISTEN_FDNAMES", "nvpv");
    unit_env(&mut c, host_uid, agent_uid);
    c.stdin(Stdio::from(OwnedFd::from(nvpv)))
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

/// The agent's session on `mgmt`: the exclusive handshake; a method CP-020 does not serve answered
/// `ERR_FEATURE_PLANNED`, a route body that does not decode `ERR_MALFORMED_MESSAGE`, and (S4.21) the routed racks
/// snapshot answered 200 from the process's own baseline, which `main` shares between its two sessions; shutdown.
fn agent_session(path: &Path, uid: u32, child: Child) -> Child {
    // SEAM-16 INV-EXT-80: an account check needs a stream dialled with SO_PASSCRED
    let dialled = HostSession::dial(path).expect("connect mgmt.sock");
    let mut s = match HostSession::handshake_exclusive_dialled(
        dialled,
        &expectation("nv-stx.mgmt-handler.v1", uid),
        Timeouts::default(),
    ) {
        Ok(s) => s,
        Err(e) => fail(child, format!("mgmt handshake: {e:?}")),
    };
    assert!(s.accepts(0), "the mgmt family is negotiated");
    let ids = DispatchIds::new(ReconcileRef::Operation { operation_id: 3 }, [0x3C; 32]).unwrap();
    let reply = s
        .dispatch(0, 2, b"{}", Duration::from_secs(5), &ids)
        .expect("dispatch");
    assert_eq!(reply.status, "ERR_FEATURE_PLANNED");
    let reply = s
        .dispatch(0, 1, b"{}", Duration::from_secs(5), &ids)
        .expect("dispatch");
    assert_eq!(reply.status, "ERR_MALFORMED_MESSAGE");
    // S4.21: the routed snapshot of one namespace
    use nv_stx_mgmt_api::dispatch::{DispatchRequest, ScopeKind, ScopeRef};
    let route = prost::Message::encode_to_vec(&DispatchRequest {
        request_id: vec![0x16; 16],
        operation: "namespaces.observability.racks.read".to_owned(),
        target_chain: vec![
            ScopeRef {
                kind: ScopeKind::Tenant as i32,
                id: vec![0x02; 16],
            },
            ScopeRef {
                kind: ScopeKind::Namespace as i32,
                id: vec![0x0b; 16],
            },
        ],
        deadline_unix_ms: nv_stx_mgmt_api::dispatch::DEADLINE_NO_WALL_CLOCK,
        ..Default::default()
    });
    let reply = s
        .dispatch(0, 1, &route, Duration::from_secs(5), &ids)
        .expect("dispatch");
    assert_eq!(reply.status, "", "the routed snapshot is served");
    let answer =
        nv_stx_mgmt_api::dispatch::decode_response(&reply.body).expect("a DispatchResponse");
    assert_eq!(answer.status, 200);
    let doc: serde_json::Value = serde_json::from_slice(&answer.body).expect("JSON");
    assert_eq!(doc["schema"], "nvstx.racks.snapshot.v1");
    s.shutdown(Duration::from_secs(5)).expect("shutdown");
    child
}

#[test]
fn the_activated_binary_serves_the_agent_on_mgmt_and_the_host_on_nvpv() {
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
        // this test's account is the agent; the nvpv host (nv-stx-lb) is another account
        let child = start_two(
            l3,
            l4,
            names,
            &uid.wrapping_add(1).to_string(),
            &uid.to_string(),
        );
        let mut child = agent_session(&mgmt, uid, child);
        // DENY: the agent's account on nvpv.sock is refused (no HELLO)
        match HostSession::connect(
            &nvpv,
            &expectation("nv-stx.telemetry.v1", uid),
            Timeouts::default(),
        ) {
            Err(_) => {}
            Ok(_) => fail(
                child,
                format!("{names}: the agent's account was served on nvpv.sock"),
            ),
        }
        // both loops keep serving after a session ends
        assert!(
            child.try_wait().expect("try_wait").is_none(),
            "{names}: still serving"
        );
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&d);
    }
}

#[test]
fn the_activated_binary_serves_the_hosting_service_on_nvpv() {
    let d = tmp("host");
    let uid = std::fs::metadata(&d).unwrap().uid();
    let (nvpv, mgmt) = (d.join("nvpv.sock"), d.join("mgmt.sock"));
    // this test's account is the nvpv host; the agent is another account
    let child = start_two(
        UnixListener::bind(&nvpv).unwrap(),
        UnixListener::bind(&mgmt).unwrap(),
        "nvpv:mgmt",
        &uid.to_string(),
        &uid.wrapping_add(1).to_string(),
    );
    let session = match HostSession::connect(
        &nvpv,
        &expectation("nv-stx.telemetry.v1", uid),
        Timeouts::default(),
    ) {
        Ok(s) => s,
        Err(e) => fail(child, format!("nvpv handshake: {e:?}")),
    };
    assert!(session.accepts(0), "the telemetry family is negotiated");
    session.shutdown(Duration::from_secs(5)).expect("shutdown");
    // DENY: the host's account on mgmt.sock is refused
    let dialled = HostSession::dial(&mgmt).unwrap();
    let mut child = child;
    if HostSession::handshake_exclusive_dialled(
        dialled,
        &expectation("nv-stx.mgmt-handler.v1", uid),
        Timeouts::default(),
    )
    .is_ok()
    {
        fail(
            child,
            "the host's account was served on mgmt.sock".to_owned(),
        );
    }
    assert!(child.try_wait().expect("try_wait").is_none());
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
}

/// The `mgmt` listener is required (CP-020 declares `nv-stx.mgmt-handler.v1`): an activation passing only `nvpv`
/// adopts nothing and exits 69.
#[test]
fn without_the_mgmt_listener_the_binary_exits_69_provider_unavailable() {
    let d = tmp("nomgmt");
    let out = exited(start_nvpv_only(
        UnixListener::bind(d.join("nvpv.sock")).unwrap(),
        "1001",
        "1002",
    ));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(69), "{stderr}");
    assert!(stderr.contains("EXT_PROVIDER_UNAVAILABLE"), "{stderr}");
    let _ = std::fs::remove_dir_all(&d);
}

/// Slice 2, ruling S1, end to end: the real binary under the real host. Three 1024-edge views (about 120 KiB each)
/// are more than the host's `max_body` (`DEFAULT_MAX_BODY`, 256 KiB) in one reply, and the provider SDK answers a
/// reply over it with `ERR_LIMIT_EXCEEDED`. Every resume of a valid cursor must still answer `""`, one page at a time.
/// Activated with both listeners, as main's activation requires: this test's account is the `nvpv` host (the hosting
/// service), and the agent is another account on `mgmt`.
#[test]
fn the_activated_binary_pages_a_resume_within_the_hosts_max_body() {
    let d = tmp("paging");
    let uid = std::fs::metadata(&d).unwrap().uid();
    let (path, mgmt) = (d.join("nvpv.sock"), d.join("mgmt.sock"));
    let mut child = start_two(
        UnixListener::bind(&path).expect("bind nvpv"),
        UnixListener::bind(&mgmt).expect("bind mgmt"),
        "nvpv:mgmt",
        &uid.to_string(),
        &uid.wrapping_add(1).to_string(),
    );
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
    // interval 4 closes 3.4 s after the anchor (period 1 s, close_after 400 ms), and every dispatch first closes what
    // is due: a page dispatched after that also returns view 4, its collectors missing, which is correct. So views 1-3
    // are all there and anything after them continues the sequence with no gap or repeat (the queue's red runs took
    // 3.67-3.90 s, the green ones 3.25-3.56 s)
    assert!(got.len() >= 3, "views 1-3 are all resumed: {got:?}");
    let want: Vec<String> = (1..=got.len()).map(|k| k.to_string()).collect();
    assert_eq!(got, want);
    session.shutdown(Duration::from_secs(5)).expect("shutdown");
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn an_activated_binary_with_a_bad_host_uid_exits_78_naming_the_variable() {
    let d = tmp("baduid");
    let bad = "not-a-uid-7f3a";
    let out = exited(start_two(
        UnixListener::bind(d.join("nvpv.sock")).unwrap(),
        UnixListener::bind(d.join("mgmt.sock")).unwrap(),
        "nvpv:mgmt",
        bad,
        "1002",
    ));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(78), "{stderr}");
    assert!(stderr.contains("NVSTX_PROVIDER_HOST_UID"), "{stderr}");
    assert!(!stderr.contains(bad), "the value leaked: {stderr}");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn an_activated_binary_whose_agent_is_the_host_exits_78() {
    let d = tmp("sameuid");
    let out = exited(start_two(
        UnixListener::bind(d.join("nvpv.sock")).unwrap(),
        UnixListener::bind(d.join("mgmt.sock")).unwrap(),
        "nvpv:mgmt",
        "4242",
        "4242",
    ));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(78), "{stderr}");
    assert!(stderr.contains("NVSTX_PROVIDER_AGENT_UID"), "{stderr}");
    assert!(!stderr.contains("4242"), "the value leaked: {stderr}");
    let _ = std::fs::remove_dir_all(&d);
}
