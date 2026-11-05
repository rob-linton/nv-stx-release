//! The bed lb's READY (WP-D0-16 P5-3d-0; plan `PLANS/implementation/notes/WP-D0-16-P5-3c-lb-ready.md` §0 and
//! P5-3d-0 "Tests", L1-L8), both halves, with the real `nv-stx-lb` binary:
//! * systemd's notification socket is an in-process `UnixDatagram` named by `NOTIFY_SOCKET`;
//! * storage is the in-process acceptor of the session tests (`src/session/acceptor.rs`, built from nv-stx-rpc's
//!   acceptor side, independent of the lb's initiator), and the bed files are the shared fixtures (`fixtures.rs`, written
//!   by nv-stx-identity's writers); both are shared by path, as `tests/ct_ffi_11_artifact.rs` shares them;
//! * the TLS client is rustls on aws-lc-rs that trusts only the fixture chain's issuer and checks the server name.
//!
//! READY=1 must arrive only after (a) the admission files, (b) a Ready storage session and (c) `lb.s3` bound. In a user
//! namespace that does not map this uid (oracle: `/proc/self/uid_map`, which the product does not read) the binary
//! refuses its own keys, so a READY case there asserts the fail-closed 78 instead and says so; a run with every case on
//! that branch is NO DATA for READY.
#![cfg(all(target_os = "linux", feature = "bed-file-identity"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::print_stderr,
    reason = "an integration-test file (SEAM-01 §3.11); stderr names the unmapped-namespace branch for the run log"
)]

use std::io::{Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixDatagram;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName};
use serde_json::{Map, Value, json};

#[path = "../src/admission/fixtures.rs"]
mod fixtures;

#[path = "../src/session/acceptor.rs"]
mod acceptor;

use acceptor::{After, Fault, Report, Script, StorageId};

/// The SNI name in the fixture `lb.s3` leaf's SAN (`fixtures::service_id`).
const NAME: &str = "lb.bed.invalid";
/// The lb's start budget (P5-3c-2 `START_BUDGET`, a constant) plus a margin.
const START_WAIT: Duration = Duration::from_secs(30);

fn unmapped() -> bool {
    std::fs::read_to_string("/proc/self/uid_map")
        .expect("harness: /proc/self/uid_map")
        .lines()
        .next()
        .is_none()
}

fn free_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .expect("harness: a free port")
        .local_addr()
        .expect("addr")
        .port()
}

/// What storage does in a case.
enum Storage {
    /// No acceptor at all.
    None,
    /// The in-process acceptor with this fault and ending.
    Acceptor(Fault, After),
    /// A bare listener that never accepts: whether anything connected is read after the run.
    Watch,
}

/// One bed: its files, config, notification socket and storage side.
struct Case {
    dir: PathBuf,
    config: PathBuf,
    notify: UnixDatagram,
    notify_path: PathBuf,
    port: u16,
    issuer: CertificateDer<'static>,
    storage: Option<JoinHandle<Report>>,
    watch: Option<nv_stx_transport::local_ipc::seqpacket::SeqpacketListener>,
}

fn now_ms() -> u64 {
    #[allow(
        clippy::disallowed_methods,
        reason = "the harness issues the bed now, on the clock the binary's load check reads (SEAM-13 §3.15a)"
    )]
    let now = std::time::SystemTime::now();
    u64::try_from(
        now.duration_since(std::time::UNIX_EPOCH)
            .expect("harness: clock after the epoch")
            .as_millis(),
    )
    .expect("ms")
}

fn case(tag: &str, storage: Storage, port: u16) -> Case {
    let dir = std::env::temp_dir().join(format!("nvlb-ready-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("harness: scratch");
    let now = now_ms();
    let bed = fixtures::Bed::new(&dir.join("bed"), now);
    let issuer = CertificateDer::pem_slice_iter(
        std::fs::read(&bed.s3_cert_chain)
            .expect("s3 chain")
            .as_slice(),
    )
    .nth(1)
    .expect("issuer")
    .expect("pem");
    let st = StorageId::new(&bed.member, now);
    // the lb trusts storage's issuer (P5-3c-2); bed.trust_bundle is overwritten with it
    fixtures::write(&bed.dir, "ca.pem", st.ca_pem.as_bytes(), 0o644);
    let mut values = json!({
        "net": {
            "frontend": { "interface": "lo", "address": "127.0.0.1" },
            "listeners": { "lb_s3": { "port": port } }
        },
        "runtime_dir": dir.join("run").to_str().expect("utf-8"),
        "topology": { "site": "bed", "rack": "bed", "server": tag }
    });
    values["identity"] = bed.identity_json();
    let sock = dir.join("run/storage/rpc.sock");
    let (storage, watch) = match storage {
        Storage::None => (None, None),
        Storage::Acceptor(fault, after) => {
            let mut s = Script::conformant(&st);
            s.fault = fault;
            s.after = after;
            (Some(acceptor::spawn(&sock, st, s)), None)
        }
        Storage::Watch => {
            std::fs::create_dir_all(sock.parent().expect("parent")).expect("dir");
            let l = nv_stx_transport::local_ipc::seqpacket::SeqpacketListener::bind(&sock, 0o600)
                .expect("harness: watch socket");
            rustix::io::ioctl_fionbio(&l, true).expect("non-blocking");
            (None, Some(l))
        }
    };
    let mut env = Map::new();
    env.insert("schema".into(), json!(nv_stx_config::effective::SCHEMA));
    env.insert("role".into(), json!("lb"));
    env.insert("generation".into(), json!("1"));
    env.insert("release".into(), json!("00".repeat(32)));
    env.insert("preset".into(), json!("lb-ready"));
    env.insert("provenance".into(), json!({}));
    env.insert("values".into(), values);
    let digest = nv_stx_config::effective::digest_of(&env).expect("digest");
    env.insert("digest".into(), json!(digest));
    let config = dir.join("lb.json");
    std::fs::write(
        &config,
        nv_stx_config::effective::canonical(&Value::Object(env)).expect("canonical"),
    )
    .expect("write config");
    let notify_path = dir.join("notify.sock");
    let notify = UnixDatagram::bind(&notify_path).expect("harness: notify socket");
    notify
        .set_read_timeout(Some(Duration::from_millis(100)))
        .expect("timeout");
    Case {
        dir,
        config,
        notify,
        notify_path,
        port,
        issuer,
        storage,
        watch,
    }
}

/// The running binary; killed if a test ends before it does.
struct Lb(Child);

impl Drop for Lb {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

impl Case {
    fn spawn(&self) -> Lb {
        self.spawn_notifying(&self.notify_path)
    }

    /// The binary with `NOTIFY_SOCKET` set to `notify`.
    fn spawn_notifying(&self, notify: &std::path::Path) -> Lb {
        Lb(Command::new(env!("CARGO_BIN_EXE_nv-stx-lb"))
            .args(["--config", self.config.to_str().expect("utf-8")])
            .env("NOTIFY_SOCKET", notify)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("harness: spawn nv-stx-lb"))
    }

    /// The next notification within `within`, if any.
    fn message(&self, within: Duration) -> Option<String> {
        let end = Instant::now() + within;
        let mut buf = [0u8; 1024];
        while Instant::now() < end {
            if let Ok(n) = self.notify.recv(&mut buf) {
                return Some(String::from_utf8_lossy(&buf[..n]).into_owned());
            }
        }
        None
    }

    /// Waits for `READY=1` (true) or the process's exit (false), collecting nothing else.
    fn ready(&self, lb: &mut Lb, within: Duration) -> bool {
        let end = Instant::now() + within;
        while Instant::now() < end {
            if let Some(m) = self.message(Duration::from_millis(100)) {
                assert_eq!(m, "READY=1", "the first notification is READY=1");
                return true;
            }
            if matches!(lb.0.try_wait(), Ok(Some(_))) {
                return false;
            }
        }
        panic!("harness: neither READY=1 nor an exit within {within:?}");
    }

    fn addr(&self) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::LOCALHOST, self.port))
    }

    fn storage_report(&mut self) -> Report {
        self.storage
            .take()
            .expect("an acceptor")
            .join()
            .expect("harness: the acceptor thread")
    }
}

impl Drop for Case {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The exit code within `within`.
fn exit(lb: &mut Lb, within: Duration) -> i32 {
    let end = Instant::now() + within;
    while Instant::now() < end {
        if let Ok(Some(s)) = lb.0.try_wait() {
            return s.code().expect("an exit code, not a signal");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("harness: nv-stx-lb did not exit within {within:?}");
}

fn sigterm(lb: &Lb) {
    rustix::process::kill_process(
        rustix::process::Pid::from_child(&lb.0),
        rustix::process::Signal::TERM,
    )
    .expect("harness: SIGTERM");
}

fn client(issuer: &CertificateDer<'static>) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(issuer.clone()).expect("anchor");
    let mut c = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .expect("tls13")
    .with_root_certificates(roots)
    .with_no_client_auth();
    c.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(c)
}

/// What one TLS exchange gave: the response bytes, or the rustls error the handshake or read failed with.
struct Exchange {
    response: Result<Vec<u8>, std::io::Error>,
    version: Option<rustls::ProtocolVersion>,
    alpn: Option<Vec<u8>>,
}

fn exchange(c: &Case, name: ServerName<'static>, request: &[u8]) -> Exchange {
    let tcp = TcpStream::connect(c.addr()).expect("connect to lb.s3");
    tcp.set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    let conn = rustls::ClientConnection::new(client(&c.issuer), name).expect("client");
    let mut s = rustls::StreamOwned::new(conn, tcp);
    let mut got = Vec::new();
    let response = s
        .write_all(request)
        .and_then(|()| s.flush())
        .and_then(|()| s.read_to_end(&mut got))
        .map(|_| got);
    Exchange {
        response,
        version: s.conn.protocol_version(),
        alpn: s.conn.alpn_protocol().map(<[u8]>::to_vec),
    }
}

fn rustls_error(e: &std::io::Error) -> Option<rustls::Error> {
    e.get_ref()
        .and_then(|i| i.downcast_ref::<rustls::Error>())
        .cloned()
}

/// The `x-amz-request-id` a response carries (SEAM-07 INV-S3-40): exactly one such header, whose text parses back as
/// a SEAM-02 `RequestId` in its canonical `rq_` spelling; and no `x-amz-id-2` (§3.22, 0.4: absent until the SEAM-13
/// member secret exists).
fn request_id(response: &[u8]) -> String {
    let text = String::from_utf8(response.to_vec()).expect("ascii");
    let (head, _) = text.split_once("\r\n\r\n").expect("a head");
    let values: Vec<&str> = head
        .lines()
        .filter_map(|l| l.split_once(": "))
        .filter(|(n, _)| n.eq_ignore_ascii_case("x-amz-request-id"))
        .map(|(_, v)| v)
        .collect();
    assert_eq!(values.len(), 1, "one x-amz-request-id: {head}");
    let id: nv_stx_types::id::RequestId = values[0].parse().expect("a RequestId");
    assert!(values[0].starts_with("rq_"), "{head}");
    assert_eq!(id.to_string(), values[0], "the canonical spelling");
    assert!(
        !head.to_ascii_lowercase().contains("x-amz-id-2"),
        "no x-amz-id-2: {head}"
    );
    values[0].to_owned()
}

/// The expected not-ready 503 carrying `id`: SEAM-07 §3.22's document for the §3.23 `ServiceUnavailable` row, with
/// SEAM-20's registered message of `DEP_NOT_READY`, the same id in the header and `<RequestId>`, and an empty
/// `<HostId/>`; written here from the seam text, not by the lb's renderer.
fn expected_503(head: bool, id: &str) -> Vec<u8> {
    let message = nv_stx_errors::registry::lookup(nv_stx_errors::dep::DEP_NOT_READY)
        .expect("registered")
        .message();
    if head {
        return format!(
            "HTTP/1.1 503 Service Unavailable\r\nx-amz-request-id: {id}\r\nConnection: close\r\n\r\n"
        )
        .into_bytes();
    }
    let body = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>ServiceUnavailable</Code><Message>{message}</Message><Resource/><RequestId>{id}</RequestId><HostId/></Error>"
    );
    format!(
        "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nx-amz-request-id: {id}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// Which branch case `case` takes, printed for the run log (run with `--nocapture`: libtest hides a passing test's
/// stderr): `true` for an unmapped user namespace (the fail-closed branch), `false` for the READY branch. A run whose
/// lines are all "unmapped" is NO DATA for READY.
fn unmapped_in(case: &str) -> bool {
    let u = unmapped();
    if u {
        eprintln!(
            "lb_ready: {case}: unmapped user namespace: the fail-closed branch (78, no READY); not READY evidence"
        );
    } else {
        eprintln!("lb_ready: {case}: uid mapped: the READY branch");
    }
    u
}

/// The branch of a READY case in an unmapped namespace: the binary refuses its own keys, 78, never READY.
fn unmapped_branch(c: &Case, lb: &mut Lb) {
    assert_eq!(exit(lb, START_WAIT), 78);
    assert_eq!(c.message(Duration::from_millis(200)), None);
}

/// L1 and L6-L7 PRESERVE/DENY: READY=1 after all three conditions; then a TLS client with the SAN name as SNI gets the
/// not-ready 503 (TLS 1.3, ALPN http/1.1, the exact document, a clean close_notify), each with its own minted
/// `x-amz-request-id`, equal to its `<RequestId>`, and no `x-amz-id-2`; HEAD gets no body; an unread body still gets
/// the whole 503; no SNI and an unknown SNI get access_denied; SIGTERM: STOPPING=1, GOAWAY, exit 0.
#[test]
fn ready_then_the_503_then_sigterm_stops_cleanly() {
    let mut c = case(
        "l1",
        Storage::Acceptor(Fault::None, After::HoldUntilEof),
        free_port(),
    );
    let mut lb = c.spawn();
    if unmapped_in("l1") {
        return unmapped_branch(&c, &mut lb);
    }
    assert!(
        c.ready(&mut lb, START_WAIT),
        "READY=1 (exit: {:?})",
        lb.0.try_wait()
    );
    // (c): lb.s3 was bound before READY=1 was sent
    TcpStream::connect(c.addr()).expect("lb.s3 accepts at READY");
    let get = exchange(
        &c,
        ServerName::try_from(NAME).expect("name"),
        b"GET /bucket/key HTTP/1.1\r\nHost: lb.bed.invalid\r\n\r\n",
    );
    assert_eq!(get.version, Some(rustls::ProtocolVersion::TLSv1_3));
    assert_eq!(get.alpn.as_deref(), Some(&b"http/1.1"[..]));
    // a clean EOF is the server's close_notify; a bare TCP close is UnexpectedEof
    let get = get.response.expect("503 then close_notify");
    // the binary's own 503 against INV-S3-40 (SEAM-07): a minted id in the header and the same text in <RequestId>;
    // and §3.22 (0.4): no x-amz-id-2, an empty <HostId/>
    let get_id = request_id(&get);
    assert_eq!(get, expected_503(false, &get_id));
    let head = exchange(
        &c,
        ServerName::try_from(NAME).expect("name"),
        b"HEAD /bucket/key HTTP/1.1\r\nHost: lb.bed.invalid\r\n\r\n",
    );
    let head = head.response.expect("503 then close_notify");
    let head_id = request_id(&head);
    assert_eq!(head, expected_503(true, &head_id));
    let mut put =
        b"PUT /bucket/key HTTP/1.1\r\nHost: lb.bed.invalid\r\nContent-Length: 1048576\r\n\r\n"
            .to_vec();
    put.extend(std::iter::repeat_n(0x5Au8, 64 * 1024));
    let put = exchange(&c, ServerName::try_from(NAME).expect("name"), &put);
    let put = put
        .response
        .expect("an unread body: the whole 503, then close_notify");
    let put_id = request_id(&put);
    assert_eq!(put, expected_503(false, &put_id));
    // one id per response
    assert!(
        get_id != head_id && head_id != put_id && get_id != put_id,
        "{get_id} {head_id} {put_id}"
    );
    // DENY (Q4: assert the alert actually sent): no SNI, and an SNI the leaf does not carry
    for name in [
        ServerName::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST).into()),
        ServerName::try_from("other.bed.invalid").expect("name"),
    ] {
        let e = exchange(&c, name.clone(), b"GET / HTTP/1.1\r\n\r\n")
            .response
            .expect_err("DENY: no certificate for this hello");
        assert_eq!(
            rustls_error(&e),
            Some(rustls::Error::AlertReceived(
                rustls::AlertDescription::AccessDenied
            )),
            "{name:?}: {e}"
        );
    }
    // SIGTERM: STOPPING=1, then GOAWAY on the session, then exit 0
    sigterm(&lb);
    assert_eq!(
        c.message(Duration::from_secs(5)).as_deref(),
        Some("STOPPING=1")
    );
    assert_eq!(exit(&mut lb, Duration::from_secs(10)), 0);
    let r = c.storage_report();
    assert_eq!(r.finish_verified, Some(true), "{r:?}");
    assert!(r.goaway, "GOAWAY on the session at the stop: {r:?}");
    assert!(
        TcpStream::connect(c.addr()).is_err(),
        "lb.s3 closed at exit"
    );
}

/// L2 DENY: no storage within the start budget is 75, never READY, and lb.s3 is never bound meanwhile.
#[test]
fn no_storage_is_75_never_ready_and_nothing_listens() {
    let c = case("l2", Storage::None, free_port());
    let mut lb = c.spawn();
    let want = if unmapped_in("l2") { 78 } else { 75 };
    let end = Instant::now() + START_WAIT;
    let code = loop {
        if let Some(m) = c.message(Duration::from_millis(400)) {
            panic!("DENY: no notification without storage, got {m:?}");
        }
        // the bind follows the session: nothing may accept on lb.s3 while there is none
        assert!(
            TcpStream::connect_timeout(&c.addr(), Duration::from_millis(100)).is_err(),
            "lb.s3 accepted without a storage session"
        );
        if let Ok(Some(s)) = lb.0.try_wait() {
            break s.code().expect("code");
        }
        assert!(
            Instant::now() < end,
            "harness: no exit within {START_WAIT:?}"
        );
    };
    assert_eq!(code, want);
}

/// L3 DENY: the session lost after READY is 75 (never READY without a session), and no STOPPING=1.
#[test]
fn a_session_lost_after_ready_is_75() {
    let mut c = case(
        "l3",
        Storage::Acceptor(Fault::None, After::Close),
        free_port(),
    );
    let mut lb = c.spawn();
    if unmapped_in("l3") {
        return unmapped_branch(&c, &mut lb);
    }
    assert!(c.ready(&mut lb, START_WAIT), "READY=1 first");
    assert_eq!(exit(&mut lb, Duration::from_secs(10)), 75);
    assert_eq!(
        c.message(Duration::from_millis(200)),
        None,
        "no STOPPING=1 for a lost session"
    );
    assert_eq!(c.storage_report().finish_verified, Some(true));
}

/// L4 DENY: a bad admission file is 78 before anything connects: no HELLO, so no session and no bind; never READY.
#[test]
fn a_bad_admission_file_is_78_with_no_hello_and_no_bind() {
    let c = case("l4", Storage::Watch, free_port());
    fixtures::write(
        &c.dir.join("bed"),
        "admission.cose",
        b"not a COSE_Sign1",
        0o600,
    );
    let mut lb = c.spawn();
    assert_eq!(exit(&mut lb, START_WAIT), 78);
    assert_eq!(c.message(Duration::from_millis(200)), None, "never READY");
    // storage's socket was never connected to: a connection, even one closed since, would wait in the accept queue
    let watch = c.watch.as_ref().expect("watch");
    assert!(
        watch.accept().is_err(),
        "DENY: the lb dialled storage with a bad admission file"
    );
    assert!(TcpStream::connect(c.addr()).is_err(), "nothing bound");
}

/// L5 DENY: lb.s3's port taken: the session forms and is held, yet no READY: exit 78 (NET_BIND_PORT_IN_USE).
#[test]
fn the_lb_s3_port_taken_is_78_and_never_ready() {
    let held = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("harness: hold a port");
    let port = held.local_addr().expect("addr").port();
    let mut c = case(
        "l5",
        Storage::Acceptor(Fault::None, After::HoldUntilEof),
        port,
    );
    let mut lb = c.spawn();
    if unmapped_in("l5") {
        return unmapped_branch(&c, &mut lb);
    }
    // with the session held open, a 75 (a lost session) cannot stand in for the bind refusal
    assert_eq!(exit(&mut lb, START_WAIT), 78);
    assert_eq!(
        c.message(Duration::from_millis(200)),
        None,
        "DENY: READY without lb.s3"
    );
    let r = c.storage_report();
    assert_eq!(r.finish_verified, Some(true), "the session formed: {r:?}");
    drop(held);
}

/// L9 DENY: READY=1 that cannot be delivered (`NOTIFY_SOCKET` names no socket) is never assumed sent: exit 70 after the
/// session and the bind, never a running lb that systemd would time out. The pair is L1, where the same start delivers.
#[test]
fn an_undeliverable_ready_is_70() {
    let mut c = case(
        "l9",
        Storage::Acceptor(Fault::None, After::HoldUntilEof),
        free_port(),
    );
    let mut lb = c.spawn_notifying(&c.dir.join("no-such.sock"));
    if unmapped_in("l9") {
        return unmapped_branch(&c, &mut lb);
    }
    assert_eq!(exit(&mut lb, START_WAIT), 70);
    assert_eq!(
        c.storage_report().finish_verified,
        Some(true),
        "the session formed first"
    );
}

/// L8 PRESERVE: SIGTERM before the session forms (storage silent) is STOPPING=1, then exit 0, never READY.
#[test]
fn sigterm_before_the_session_forms_is_stopping_then_0() {
    let mut c = case(
        "l8",
        Storage::Acceptor(Fault::Silent, After::Close),
        free_port(),
    );
    let mut lb = c.spawn();
    if unmapped_in("l8") {
        return unmapped_branch(&c, &mut lb);
    }
    // the stop signals are installed before the session's start budget (plan §4 L2)
    std::thread::sleep(Duration::from_millis(1_000));
    assert!(matches!(lb.0.try_wait(), Ok(None)), "still starting");
    sigterm(&lb);
    assert_eq!(
        c.message(Duration::from_secs(5)).as_deref(),
        Some("STOPPING=1")
    );
    assert_eq!(exit(&mut lb, Duration::from_secs(10)), 0);
    assert_eq!(c.message(Duration::from_millis(200)), None, "never READY");
    assert!(
        c.storage_report().accepted,
        "harness: the lb reached storage's socket"
    );
}
