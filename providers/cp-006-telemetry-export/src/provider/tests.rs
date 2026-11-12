//! S4.22 S2a, the provider half (CP-023's and CP-020's test shape): the environment parse (each refusal is exit 78
//! naming its variable; socket activation is `nv_stx_provider_sdk::activation`, CT-EXT-87, and the binary test
//! `tests/main_activation.rs`), and real sessions on a temporary Unix socket: the `HELLO` lists exactly
//! `nv-stx.telemetry-export.v1` (a host that admits only that family completes it), every `DISPATCH` is answered
//! `ERR_FEATURE_PLANNED` and the session stays usable, a host disconnect is survived, and another host account is
//! refused (DENY) while the agent's account is served (ALLOW).

use super::*;

use std::collections::HashMap;
use std::io::{ErrorKind, Read};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicU32;
use std::time::Instant;

use nv_stx_extension_api::provider_channel::host::{
    DispatchIds, FamilyRef, HostSession, ProviderExpectation, ReconcileRef, Timeouts,
};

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

/// The family, its methods and the words, written out (ruling Q1; nv-stx6's C3 for `audit_ack`).
#[test]
fn the_family_and_its_words_are_pinned() {
    assert_eq!(FAMILY, ("nv-stx.telemetry-export.v1", 1, 0));
    // CP-020 keeps nv-stx.telemetry.v1; CP-006's family is its own (ruling Q1)
    assert_ne!(FAMILY.0, "nv-stx.telemetry.v1");
    assert_eq!(
        (
            METHOD_METRICS_SNAPSHOT,
            METHOD_AUDIT_BATCHES,
            METHOD_AUDIT_ACK
        ),
        (1, 2, 3)
    );
    assert_eq!(FD_NAME, "nvpv");
    assert_eq!(ENV_RELEASE_DIGEST, "NVSTX_PROVIDER_RELEASE_DIGEST");
    assert_eq!(ENV_HOST_UID, "NVSTX_PROVIDER_HOST_UID");
    assert_eq!(NO_METHOD_STATUS, "ERR_FEATURE_PLANNED");
    assert_eq!(EX_CONFIG, 78);
}

#[test]
fn the_environment_gives_the_digest_and_the_agent_uid() {
    let cfg = ProviderConfig::from_env(env(&[
        (ENV_RELEASE_DIGEST, DIGEST_HEX),
        (ENV_HOST_UID, "1001"),
    ]))
    .unwrap();
    assert_eq!(cfg.host_uid, 1001);
    assert_eq!(cfg.release_digest[0], 0x01);
    assert_eq!(cfg.release_digest[31], 0xef);
    let hello = cfg.hello();
    // exactly the one family, nothing else (no mgmt-handler family: ruling Q11)
    assert_eq!(
        hello.families,
        [("nv-stx.telemetry-export.v1".to_owned(), 1, 0)]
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
fn a_bad_agent_uid_is_exit_78_naming_the_variable() {
    for bad in ["", "-1", "+5", " 5", "abc", "4294967296", "1.0"] {
        let e = cfg_err(&[(ENV_RELEASE_DIGEST, DIGEST_HEX), (ENV_HOST_UID, bad)]);
        assert_eq!((e.variable, e.exit_code()), (ENV_HOST_UID, 78), "{bad:?}");
        assert!(bad.is_empty() || !e.to_string().contains(bad));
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
    for method in [
        METHOD_METRICS_SNAPSHOT,
        METHOD_AUDIT_BATCHES,
        METHOD_AUDIT_ACK,
        0,
        4,
        u16::MAX,
    ] {
        assert_eq!(handle(0, method, b"{}"), Err("ERR_FEATURE_PLANNED"));
    }
    assert_eq!(handle(1, 1, b""), Err(NO_METHOD_STATUS));
}

static SEQ: AtomicU32 = AtomicU32::new(0);

/// A fresh directory under the system temp dir (short, so the socket path fits `sun_path`).
fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "cp006-{tag}-{}-{}",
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
    dir: PathBuf,
    path: PathBuf,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<u64>>,
}

impl Running {
    fn start(tag: &str, cfg: ProviderConfig) -> Self {
        let dir = tmp(tag);
        let path = dir.join("nvpv.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let s = Arc::clone(&stop);
        let thread = std::thread::spawn(move || serve_listener(&listener, &cfg, &s));
        Self {
            dir,
            path,
            stop,
            thread: Some(thread),
        }
    }

    /// Stops the loop (flag, then one wake-up connection) and returns its session count.
    fn finish(mut self) -> u64 {
        self.stop.store(true, Ordering::SeqCst);
        let _ = UnixStream::connect(&self.path);
        let n = self.thread.take().unwrap().join().unwrap();
        let _ = std::fs::remove_dir_all(&self.dir);
        n
    }
}

/// This test process's uid: the owner of a directory it just created.
fn own_uid() -> u32 {
    let d = tmp("uid");
    let uid = std::fs::metadata(&d).unwrap().uid();
    let _ = std::fs::remove_dir_all(&d);
    uid
}

fn cfg_for(host_uid: u32) -> ProviderConfig {
    let mut cfg = ProviderConfig::from_env(env(&[
        (ENV_RELEASE_DIGEST, DIGEST_HEX),
        (ENV_HOST_UID, "0"),
    ]))
    .unwrap();
    cfg.host_uid = host_uid;
    cfg
}

/// What the agent expects of CP-006 (its `ProviderSpec`): the admitted digest, the one family, its own account.
fn expectation(cfg: &ProviderConfig, uid: u32) -> ProviderExpectation {
    ProviderExpectation {
        admitted_digest: cfg.release_digest,
        families: vec![FamilyRef {
            id: "nv-stx.telemetry-export.v1".to_owned(),
            major: 1,
        }],
        peer_uid: Some(uid),
    }
}

fn ids() -> DispatchIds {
    DispatchIds::new(ReconcileRef::Operation { operation_id: 6 }, [0; 32]).unwrap()
}

#[test]
fn hello_carries_the_family_and_digest_and_a_host_disconnect_is_survived() {
    let cfg = cfg_for(own_uid());
    let digest = cfg.release_digest;
    let p = Running::start("hello", cfg);
    for round in 0..2 {
        let mut host = UnixStream::connect(&p.path).unwrap();
        let hello = drain(&mut host, Duration::from_millis(500));
        // the HELLO frame's body carries the digest bytes and the family id verbatim (protobuf bytes and string)
        assert!(contains(&hello, &digest), "round {round}: digest in HELLO");
        assert!(
            contains(&hello, b"nv-stx.telemetry-export.v1"),
            "round {round}: family in HELLO"
        );
        assert!(
            !contains(&hello, b"nv-stx.mgmt-handler.v1"),
            "round {round}: no management family (ruling Q11)"
        );
        // the host disconnects before HELLO_ACK; the provider survives and serves the next connection
        drop(host);
    }
    assert_eq!(p.finish(), 2);
}

/// The HELLO lists exactly `nv-stx.telemetry-export.v1`: a host that admits a HELLO only when it lists exactly the
/// expected families (`handshake_exclusive_dialled`, which refuses an extra, a missing or an empty list) completes the
/// session; every method's DISPATCH, and an undefined one, is answered `ERR_FEATURE_PLANNED`, and the session stays
/// usable after each. DENY (paired): a host expecting another family (CP-020's) is refused by the same provider.
#[test]
fn the_hello_lists_exactly_the_family_and_every_dispatch_is_feature_planned() {
    let uid = own_uid();
    let cfg = cfg_for(uid);
    let expect = expectation(&cfg, uid);
    let p = Running::start("exact", cfg.clone());
    let mut session = HostSession::handshake_exclusive_dialled(
        HostSession::dial(&p.path).unwrap(),
        &expect,
        Timeouts::default(),
    )
    .expect("the HELLO lists exactly the expected family");
    assert!(session.accepts(0));
    for method in [
        METHOD_METRICS_SNAPSHOT,
        METHOD_AUDIT_BATCHES,
        METHOD_AUDIT_ACK,
        9,
    ] {
        let reply = session
            .dispatch(0, method, b"{}", Duration::from_secs(5), &ids())
            .unwrap_or_else(|e| panic!("method {method}: {e:?}"));
        assert_eq!(reply.status, "ERR_FEATURE_PLANNED", "method {method}");
        assert!(reply.body.is_empty(), "method {method}");
    }
    session.shutdown(Duration::from_secs(5)).unwrap();
    // DENY: a host expecting CP-020's family is refused; the provider offers nothing else
    let mut other = expectation(&cfg, uid);
    other.families[0].id = "nv-stx.telemetry.v1".to_owned();
    assert!(HostSession::connect(&p.path, &other, Timeouts::default()).is_err());
    assert_eq!(p.finish(), 2);
}

/// DENY: a provider expecting another account than the dialler (the agent) sends it nothing, session after session,
/// and the loop goes on. ALLOW (paired): the same provider configured with the dialler's own uid completes the host
/// handshake.
#[test]
fn another_host_account_is_refused_and_the_agent_is_served() {
    let uid = own_uid();
    // DENY: the expected host is another account than this test's
    let cfg = cfg_for(uid.wrapping_add(1));
    let p = Running::start("wronguid", cfg.clone());
    for _ in 0..2 {
        let mut host = UnixStream::connect(&p.path).unwrap();
        // nothing is sent to a refused account: no HELLO, only end of file
        assert!(closed(&mut host), "a refused host gets no bytes");
    }
    assert!(
        HostSession::connect(&p.path, &expectation(&cfg, uid), Timeouts::default()).is_err(),
        "a refused host completes no handshake"
    );
    assert_eq!(p.finish(), 3);
    // ALLOW (paired): the same loop with this test's own uid completes the handshake
    let cfg = cfg_for(uid);
    let p = Running::start("rightuid", cfg.clone());
    let session = HostSession::connect(&p.path, &expectation(&cfg, uid), Timeouts::default())
        .expect("the agent's account is served");
    session.shutdown(Duration::from_secs(5)).unwrap();
    assert_eq!(p.finish(), 1);
}
