//! S1.18 slice 1, the provider half: the environment parse (each refusal is exit 78 naming its variable; socket
//! activation is `nv_stx_provider_sdk::activation`, CT-EXT-87, and the binary test `tests/main_activation.rs`), and
//! real sessions on a temporary Unix socket (HELLO contents, a host disconnect then a second session,
//! another host account refused while the loop keeps serving). The DISPATCH answer over a real host session is
//! proven from the agent's side, which links the host end (`nv-stx-agent` `mgmt::providers` tests).

use super::*;

use std::collections::HashMap;
use std::io::{ErrorKind, Read};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicU32;
use std::time::Instant;

const DIGEST_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let m: HashMap<String, String> = pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    move |k| m.get(k).cloned()
}

fn cfg_err(pairs: &[(&str, &str)]) -> EnvError {
    ProviderConfig::from_env(env(pairs)).expect_err("must be refused")
}

#[test]
fn the_family_literal_is_the_dispatch_family() {
    // the literal is what xtask package-provider reads; it must stay the family the dispatch bodies name
    assert_eq!(FAMILY, (dispatch::FAMILY_ID, dispatch::FAMILY_MAJOR, 0));
}

#[test]
fn the_environment_gives_the_digest_and_the_host_uid() {
    let cfg = ProviderConfig::from_env(env(&[
        (ENV_RELEASE_DIGEST, DIGEST_HEX),
        (ENV_HOST_UID, "1001"),
    ]))
    .unwrap();
    assert_eq!(cfg.host_uid, 1001);
    assert_eq!(cfg.release_digest[0], 0x01);
    assert_eq!(cfg.release_digest[31], 0xef);
    let hello = cfg.hello();
    assert_eq!(
        hello.families,
        [("nv-stx.mgmt-handler.v1".to_owned(), 1, 0)]
    );
    assert_eq!(hello.release_digest, cfg.release_digest);
    assert_eq!(hello.service_identity_ref, "");
}

#[test]
fn a_bad_digest_is_exit_78_naming_the_variable() {
    let upper = DIGEST_HEX.to_uppercase();
    let zero = "0".repeat(64);
    let short = &DIGEST_HEX[..62];
    let long = format!("{DIGEST_HEX}00");
    let nonhex = format!("{}g", &DIGEST_HEX[..63]);
    for bad in [
        zero.as_str(),
        upper.as_str(),
        short,
        long.as_str(),
        nonhex.as_str(),
        "",
    ] {
        let e = cfg_err(&[(ENV_RELEASE_DIGEST, bad), (ENV_HOST_UID, "1001")]);
        assert_eq!(e.variable, ENV_RELEASE_DIGEST, "{bad:?}");
        assert_eq!(e.exit_code(), 78);
        // the refusal names the variable, never the value
        assert!(e.to_string().starts_with(ENV_RELEASE_DIGEST));
        assert!(bad.is_empty() || !e.to_string().contains(bad));
    }
    assert_eq!(
        cfg_err(&[(ENV_HOST_UID, "1001")]).variable,
        ENV_RELEASE_DIGEST
    );
    // all-zero has its own reason
    assert_eq!(
        cfg_err(&[(ENV_RELEASE_DIGEST, &zero), (ENV_HOST_UID, "1")]).reason,
        "must not be all zero"
    );
}

#[test]
fn a_bad_host_uid_is_exit_78_naming_the_variable() {
    for bad in ["", "-1", "+5", " 5", "abc", "4294967296", "1.0"] {
        let e = cfg_err(&[(ENV_RELEASE_DIGEST, DIGEST_HEX), (ENV_HOST_UID, bad)]);
        assert_eq!((e.variable, e.exit_code()), (ENV_HOST_UID, 78), "{bad:?}");
    }
    let e = cfg_err(&[(ENV_RELEASE_DIGEST, DIGEST_HEX)]);
    assert_eq!(e.variable, ENV_HOST_UID);
    // the largest u32 is a uid
    let ok = ProviderConfig::from_env(env(&[
        (ENV_RELEASE_DIGEST, DIGEST_HEX),
        (ENV_HOST_UID, "4294967295"),
    ]));
    assert_eq!(ok.map(|c| c.host_uid), Ok(u32::MAX));
}

#[test]
fn every_dispatch_answers_feature_planned() {
    assert_eq!(handle(0, 1, b"{}"), Err("ERR_FEATURE_PLANNED"));
    assert_eq!(handle(0, 0, b""), Err(NO_ROUTES_STATUS));
}

/// A forward that must never be reached.
struct NoForward;

impl crate::security_profile::MetadataForward for NoForward {
    fn forward(&self, _inner: &DispatchRequest) -> crate::security_profile::Forwarded {
        panic!("nothing is forwarded for a refused dispatch")
    }
}

/// nv-stx3's SEAM-17 ruling of 16 November 2026. DENY: a routed dispatch whose `path_params` or `query` breaks its
/// bounds is answered 422 `MGT_FIELD_INVALID` naming that field, never its value, with nothing forwarded; bytes that do
/// not decode stay `ERR_MALFORMED_MESSAGE`. ALLOW: the same dispatch within its bounds reaches its operation (here an
/// unserved one, so the planned status).
#[test]
fn a_parameter_out_of_bounds_is_field_invalid_naming_the_field() {
    use nv_stx_mgmt_api::dispatch::Param;
    let base = DispatchRequest {
        request_id: vec![0x41; 16],
        operation: "a.b".into(),
        deadline_unix_ms: 1,
        ..DispatchRequest::default()
    };
    let p = |n: &str, v: &str| Param {
        name: n.into(),
        value: v.into(),
    };
    for (field, r) in [
        (
            "path_params",
            DispatchRequest {
                path_params: vec![p("a", "SECRETVALUE/x")],
                ..base.clone()
            },
        ),
        (
            "query",
            DispatchRequest {
                query: vec![p("", "SECRETVALUE")],
                ..base.clone()
            },
        ),
    ] {
        let raw = prost::Message::encode_to_vec(&r);
        let out = route(0, METHOD_ROUTE, &raw, &NoForward).expect("a problem answer");
        let a = dispatch::decode_response(&out).unwrap();
        assert_eq!(a.status, 422);
        assert!(!String::from_utf8_lossy(&a.body).contains("SECRETVALUE"));
        let v: serde_json::Value = serde_json::from_slice(&a.body).unwrap();
        assert_eq!(v["detail_code"], "MGT_FIELD_INVALID");
        assert_eq!(v["field_errors"][0]["field_id"], field);
    }
    assert_eq!(
        route(0, METHOD_ROUTE, b"\xff", &NoForward),
        Err("ERR_MALFORMED_MESSAGE")
    );
    let ok = DispatchRequest {
        path_params: vec![p("a", "v")],
        query: vec![p("q", "")],
        ..base
    };
    assert_eq!(
        route(
            0,
            METHOD_ROUTE,
            &prost::Message::encode_to_vec(&ok),
            &NoForward
        ),
        Err(NO_ROUTES_STATUS)
    );
}

static SEQ: AtomicU32 = AtomicU32::new(0);

/// A fresh directory under the system temp dir (short, so the socket path fits `sun_path`).
fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "cp023-{tag}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Everything the provider sends until it goes quiet for `quiet` or closes.
fn drain(s: &mut UnixStream, quiet: Duration) -> Vec<u8> {
    s.set_read_timeout(Some(quiet)).unwrap();
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    let until = Instant::now() + Duration::from_secs(10);
    while Instant::now() < until {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => break,
            Err(e) => panic!("read: {e}"),
        }
    }
    out
}

/// Whether the peer closed without sending anything more.
fn closed(s: &mut UnixStream) -> bool {
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut b = [0u8; 1];
    matches!(s.read(&mut b), Ok(0))
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

struct Running {
    path: PathBuf,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<u64>>,
}

impl Running {
    fn start(tag: &str, cfg: ProviderConfig) -> (Self, u32) {
        let d = tmp(tag);
        let uid = std::fs::metadata(&d).unwrap().uid();
        let path = d.join("nvpv.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let s = Arc::clone(&stop);
        let thread = std::thread::spawn(move || serve_listener(&listener, &cfg, &s));
        (
            Self {
                path,
                stop,
                thread: Some(thread),
            },
            uid,
        )
    }

    /// Stops the loop (flag, then one wake-up connection) and returns its session count.
    fn finish(mut self) -> u64 {
        self.stop.store(true, Ordering::SeqCst);
        let _ = UnixStream::connect(&self.path);
        self.thread.take().unwrap().join().unwrap()
    }
}

/// This test process's uid: the owner of a directory it just created.
fn own_uid() -> u32 {
    std::fs::metadata(tmp("uid")).unwrap().uid()
}

#[test]
fn hello_carries_the_family_and_digest_and_a_host_disconnect_is_survived() {
    let mut cfg = ProviderConfig::from_env(env(&[
        (ENV_RELEASE_DIGEST, DIGEST_HEX),
        (ENV_HOST_UID, "0"),
    ]))
    .unwrap();
    cfg.host_uid = own_uid();
    let digest = cfg.release_digest;
    let (p, _) = Running::start("hello", cfg);
    for round in 0..2 {
        let mut host = UnixStream::connect(&p.path).unwrap();
        let hello = drain(&mut host, Duration::from_millis(500));
        // the HELLO frame's body carries the digest bytes and the family id verbatim (protobuf bytes and string)
        assert!(contains(&hello, &digest), "round {round}: digest in HELLO");
        assert!(
            contains(&hello, b"nv-stx.mgmt-handler.v1"),
            "round {round}: family in HELLO"
        );
        // the host disconnects before HELLO_ACK; the provider survives and serves the next connection
        drop(host);
    }
    assert_eq!(p.finish(), 2);
}

#[test]
fn another_host_account_is_refused_and_the_loop_goes_on() {
    let mut cfg = ProviderConfig::from_env(env(&[
        (ENV_RELEASE_DIGEST, DIGEST_HEX),
        (ENV_HOST_UID, "0"),
    ]))
    .unwrap();
    // DENY: the expected host is another account than this test's
    cfg.host_uid = own_uid().wrapping_add(1);
    let (p, _) = Running::start("wronguid", cfg.clone());
    for _ in 0..2 {
        let mut host = UnixStream::connect(&p.path).unwrap();
        // nothing is sent to a refused account: no HELLO, only end of file
        assert!(closed(&mut host), "a refused host gets no bytes");
    }
    assert_eq!(p.finish(), 2);
    // ALLOW (paired): the same loop with this test's own uid sends HELLO
    cfg.host_uid = own_uid();
    let (p, _) = Running::start("rightuid", cfg);
    let mut host = UnixStream::connect(&p.path).unwrap();
    assert!(!drain(&mut host, Duration::from_millis(500)).is_empty());
    drop(host);
    assert_eq!(p.finish(), 1);
}
