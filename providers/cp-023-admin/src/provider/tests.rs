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

/// nv-stx3's SEAM-17 ruling of 16 November 2026 (at this inner hop a Param breach is an agent defect). DENY: a routed
/// dispatch whose `path_params` or `query` breaks its bounds is refused `ERR_MALFORMED_MESSAGE`, exactly like bytes that
/// do not decode, with nothing forwarded and never a 422. ALLOW: the same dispatch within its bounds reaches its
/// operation (here an unserved one, so the planned status).
#[test]
fn a_parameter_out_of_bounds_is_refused_as_malformed() {
    use nv_stx_mgmt_api::dispatch::PathParam;
    let base = DispatchRequest {
        request_id: vec![0x41; 16],
        operation: "a.b".into(),
        deadline_unix_ms: 1,
        ..DispatchRequest::default()
    };
    let p = |n: &str, v: &str| PathParam {
        name: n.into(),
        value: v.into(),
    };
    for r in [
        DispatchRequest {
            path_params: vec![p("a", "SECRETVALUE/x")],
            ..base.clone()
        },
        DispatchRequest {
            query: vec![p("", "SECRETVALUE")],
            ..base.clone()
        },
    ] {
        let raw = prost::Message::encode_to_vec(&r);
        assert_eq!(
            route(0, METHOD_ROUTE, &raw, &NoForward),
            Err("ERR_MALFORMED_MESSAGE"),
            "{r:?}"
        );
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

thread_local! {
    /// The events [`Capture`] saw on this thread, as text.
    static EVENTS: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// A tracing subscriber that keeps each event as text in the emitting thread's own buffer (the storage harness's
/// `exec::tests::captured` pattern). It is the process-wide default, so a callsite first reached by a parallel test is
/// never cached as disabled; each libtest test runs on its own thread, so another test's events never appear here.
/// (S4.20 P2-3) The billing intake tests share it: one process-wide subscriber per test binary.
struct Capture;

pub(crate) fn captured<R>(f: impl FnOnce() -> R) -> (R, String) {
    static INSTALLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    let installed =
        *INSTALLED.get_or_init(|| tracing::subscriber::set_global_default(Capture).is_ok());
    assert!(
        installed,
        "harness: another global tracing subscriber is set"
    );
    tracing::callsite::rebuild_interest_cache();
    EVENTS.with(|e| e.borrow_mut().clear());
    let r = f();
    let events = EVENTS.with(|e| e.borrow_mut().drain(..).collect::<Vec<_>>());
    (r, events.join("\n"))
}

impl tracing::Subscriber for Capture {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        struct Text(String);
        impl tracing::field::Visit for Text {
            fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn core::fmt::Debug) {
                self.0.push_str(&format!("{}={v:?} ", f.name()));
            }
        }
        let mut t = Text(format!("{} ", event.metadata().level()));
        event.record(&mut t);
        EVENTS.with(|e| e.borrow_mut().push(t.0));
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// A CP-019 stand-in that only counts: a refused request is never forwarded.
#[derive(Default)]
struct Counting(std::cell::Cell<usize>);

impl MetadataForward for Counting {
    fn forward(&self, _: &DispatchRequest) -> security_profile::Forwarded {
        self.0.set(self.0.get() + 1);
        security_profile::Forwarded::NotSent
    }
}

/// A routed request carrying `n` path parameters, each value a distinctive marker the log must never show.
fn with_path_params(n: usize) -> Vec<u8> {
    let request = DispatchRequest {
        request_id: vec![0x41; 16],
        operation: "system.params.probe".to_owned(),
        deadline_unix_ms: 1,
        path_params: (0..n)
            .map(|i| dispatch::PathParam {
                name: format!("p{i}"),
                value: format!("pathvaluemarker{i}"),
            })
            .collect(),
        ..DispatchRequest::default()
    };
    prost::Message::encode_to_vec(&request)
}

/// SEAM-17 INV-MGT-42 (nv-stx3's ruling), the inner hop. DENY: nine path parameters (one past `MAX_PATH_PARAMS`)
/// answer `ERR_MALFORMED_MESSAGE` (no 422 here), nothing is forwarded, and the one warn names the field
/// `path_params` and the bound `count`, never a value or a parameter name. PRESERVE: eight decode, reach the
/// operation match and log no breach.
#[test]
fn an_inner_hop_with_nine_path_params_is_malformed_and_its_warn_names_only_the_bound() {
    let fwd = Counting::default();
    let body = with_path_params(dispatch::MAX_PATH_PARAMS + 1);
    let (answer, log) = captured(|| route(0, METHOD_ROUTE, &body, &fwd));
    assert_eq!(answer, Err("ERR_MALFORMED_MESSAGE"));
    assert_eq!(fwd.0.get(), 0, "a refused request is never forwarded");
    assert!(
        log.contains("dispatch Param bounds breached (an agent defect); refused as malformed"),
        "{log}"
    );
    assert!(log.starts_with("WARN "), "{log}");
    assert!(log.contains(r#"field="path_params""#), "{log}");
    assert!(log.contains(r#"bound="count""#), "{log}");
    assert!(
        !log.contains("pathvaluemarker"),
        "a value was logged: {log}"
    );
    assert!(!log.contains("p8"), "a parameter name was logged: {log}");

    // PRESERVE: at the bound the request decodes and goes on to the operation match (unserved: `handle`'s answer)
    let body = with_path_params(dispatch::MAX_PATH_PARAMS);
    let (answer, log) = captured(|| route(0, METHOD_ROUTE, &body, &fwd));
    assert_eq!(answer, handle(0, METHOD_ROUTE, &body));
    assert_ne!(answer, Err("ERR_MALFORMED_MESSAGE"));
    assert!(!log.contains("Param bounds breached"), "{log}");
}
