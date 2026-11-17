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

/// P5-3d-2: the storage double answering the front end's META requests (SEAM-03's own encoders), shared by path.
#[cfg(feature = "provider-cp-021")]
#[path = "../src/pipeline/double.rs"]
mod double;

use acceptor::{After, Fault, Report, Script, StorageId};

/// The SNI name in the fixture `lb.s3` leaf's SAN (`fixtures::service_id`).
const NAME: &str = "lb.bed.invalid";
/// P5-3d-2: the endpoint fixture binds [`NAME`] to this tenant and namespace (the front end's bed directory, OD-MD-29).
#[cfg(feature = "provider-cp-021")]
const TENANT: [u8; 16] = [0x11; 16];
#[cfg(feature = "provider-cp-021")]
const NAMESPACE: [u8; 16] = [0x22; 16];
#[cfg(feature = "provider-cp-021")]
const OWNER: [u8; 16] = [0x51; 16];
#[cfg(feature = "provider-cp-021")]
const REGION: &str = "us-east-1";
#[cfg(feature = "provider-cp-021")]
const OWNER_KEY: &str = "AKIDBEDOWNER0000001";
#[cfg(feature = "provider-cp-021")]
const SECRET: &str = "bed-owner-secret-key-0001";
/// The lb's start budget (P5-3c-2 `START_BUDGET`, a constant) plus a margin.
const START_WAIT: Duration = Duration::from_secs(30);

fn unmapped() -> bool {
    std::fs::read_to_string("/proc/self/uid_map")
        .expect("harness: /proc/self/uid_map")
        .lines()
        .next()
        .is_none()
}

/// A port for `lb.s3`, claimed and held until this test binary exits (`nv_stx_testkit::ports`). The old random pick
/// below the ephemeral range was not a reservation: a parallel pick could take the port before the lb bound it, and
/// the lb then exited 78 (train run 0954, l10, testing #1554). No claimable port is NO DATA.
fn free_port() -> u16 {
    nv_stx_testkit::ports::claim_port()
        .unwrap_or_else(|e| panic!("harness: no port for lb.s3 (NO DATA): {e}"))
        .keep()
}

/// What storage does in a case.
enum Storage {
    /// No acceptor at all.
    None,
    /// The in-process acceptor with this fault and ending.
    Acceptor(Fault, After),
    /// A bare listener that never accepts: whether anything connected is read after the run.
    Watch,
    /// (P5-3d-2) The in-process acceptor answering META from the storage double.
    #[cfg(feature = "provider-cp-021")]
    Meta(Arc<double::Double>),
    /// The first session closes at once after its handshake (lost after READY); the next connection is served like
    /// [`Storage::Meta`]. The report is the second session's.
    #[cfg(feature = "provider-cp-021")]
    LostThenMeta(Arc<double::Double>),
    /// q81: as [`Storage::LostThenMeta`], but storage is gone for the given time between the two (its socket removed,
    /// so every connect is refused), as a stopped storage is. The report is the second session's.
    #[cfg(feature = "provider-cp-021")]
    AwayThenMeta(Arc<double::Double>, Duration),
    /// WP-D3-17 L2: every session served like [`Storage::Meta`], concurrently (`acceptor::spawn_each`), and a fake
    /// nv-stx-agent on the runtime directory serving the lb's decision on [`Rotation`]'s schedule.
    #[cfg(feature = "provider-cp-021")]
    Rotate(Arc<double::Double>, Rotation),
}

/// WP-D3-17 L2: the fake agent's schedule. Decision `k` (generation 8 + k) is issued `k * period_ms` after the agent
/// starts and is valid for `life_ms`; the agent serves the newest one due, up to decision `last` (then it keeps serving
/// that one: a revoked lb's renewals stop).
#[cfg(feature = "provider-cp-021")]
#[derive(Clone, Copy)]
struct Rotation {
    period_ms: u64,
    life_ms: u64,
    last: u64,
}

/// WP-D3-17 L2: a fake nv-stx-agent on `<run>/agent/svcadmit.sock` (the shared `svcadmit` codec), serving the bed lb's
/// decisions on a [`Rotation`]: the bed member's development Lb decision bound to the lb's leaf. Gives every decision it
/// served, by index, when stopped.
#[cfg(feature = "provider-cp-021")]
struct RotatingAgent {
    stop: Arc<std::sync::atomic::AtomicBool>,
    handle: Option<JoinHandle<Vec<Vec<u8>>>>,
}

#[cfg(feature = "provider-cp-021")]
impl RotatingAgent {
    fn spawn(
        run: &std::path::Path,
        member: fixtures::Member,
        spki: [u8; 32],
        plan: Rotation,
    ) -> RotatingAgent {
        use nv_stx_identity::svcadmit::{
            AdmissionParams, Kind, MAX_REQUEST_BODY, ServiceDecisionReply, encode_frame,
            read_frame, write_frame,
        };
        let path = run.join("agent/svcadmit.sock");
        std::fs::create_dir_all(path.parent().expect("parent")).expect("harness: agent dir");
        let _ = std::fs::remove_file(&path);
        let listener =
            std::os::unix::net::UnixListener::bind(&path).expect("harness: agent socket");
        listener.set_nonblocking(true).expect("non-blocking");
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let s2 = Arc::clone(&stop);
        let t0 = now_ms();
        let handle = std::thread::spawn(move || {
            let mut made: Vec<Vec<u8>> = Vec::new();
            while !s2.load(std::sync::atomic::Ordering::SeqCst) {
                let Ok((mut c, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                };
                c.set_nonblocking(false).expect("blocking");
                c.set_read_timeout(Some(Duration::from_secs(5)))
                    .expect("timeout");
                if read_frame(&mut c, &[Kind::AdmissionParamsRequest], MAX_REQUEST_BODY).is_err() {
                    continue;
                }
                let node = nv_stx_types::id::NodeId::from_bytes([0x5A; 16]).expect("node");
                let p = AdmissionParams::new(fixtures::TD, &node, &[0xDD; 16]);
                write_frame(
                    &mut c,
                    &encode_frame(Kind::AdmissionParams, &p).expect("frame"),
                )
                .expect("write");
                if read_frame(&mut c, &[Kind::ServicePop], MAX_REQUEST_BODY).is_err() {
                    continue;
                }
                let k = ((now_ms() - t0) / plan.period_ms).min(plan.last);
                while u64::try_from(made.len()).expect("len") <= k {
                    let i = u64::try_from(made.len()).expect("len");
                    let issued = t0 + i * plan.period_ms;
                    let mut d = fixtures::lb_decision(spki, &member, issued);
                    d.common.generation = 8 + i;
                    d.common.not_after_ms = issued + plan.life_ms;
                    made.push(member.sign(&d));
                }
                let reply = ServiceDecisionReply {
                    decision: made[usize::try_from(k).expect("index")].clone(),
                };
                let _ = write_frame(
                    &mut c,
                    &encode_frame(Kind::ServiceDecision, &reply).expect("frame"),
                );
            }
            made
        });
        RotatingAgent {
            stop,
            handle: Some(handle),
        }
    }

    fn stop(mut self) -> Vec<Vec<u8>> {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        self.handle
            .take()
            .expect("once")
            .join()
            .expect("harness: agent thread")
    }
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
    /// WP-D3-17 L2 ([`Storage::Rotate`]): the concurrent acceptor and its stop, and the fake agent.
    #[cfg(feature = "provider-cp-021")]
    rotate: Option<(
        JoinHandle<Vec<Report>>,
        Arc<std::sync::atomic::AtomicBool>,
        RotatingAgent,
    )>,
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

/// A bed for `tag`. In a CP-021 build it carries the front end's endpoint fixture, binding [`NAME`] (P5-3d-2).
fn case(tag: &str, storage: Storage, port: u16) -> Case {
    case_with(tag, storage, port, cfg!(feature = "provider-cp-021"))
}

/// The front end's bed endpoint directory (`nv-stx.lb-endpoints.v1`, `src/pipeline/endpoint.rs`): [`NAME`] bound to
/// [`NAMESPACE`] of [`TENANT`].
#[cfg(feature = "provider-cp-021")]
fn endpoint_file() -> String {
    use nv_stx_types::id::{EndpointId, NamespaceId, NamespaceProfileId, TenantId};
    format!(
        "schema = \"nv-stx.lb-endpoints.v1\"\n\n[[endpoint]]\nalias = \"{NAME}\"\nendpoint = \"{}\"\ngeneration = 1\n\
         tenant = \"{}\"\nnamespace = \"{}\"\nsigning_region = \"{REGION}\"\nstate = \"active\"\nprofile_id = \"{}\"\n\
         profile_version = 1\npolicy_generation = 4\nnamespace_epoch = 2\nstorage_format_version = 1\n",
        EndpointId::from_bytes([0x31; 16]).expect("id"),
        TenantId::from_bytes(TENANT).expect("id"),
        NamespaceId::from_bytes(NAMESPACE).expect("id"),
        NamespaceProfileId::from_bytes([0x33; 16]).expect("id"),
    )
}

/// [`case`], with or without the endpoint fixture.
fn case_with(tag: &str, storage: Storage, port: u16, endpoints: bool) -> Case {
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
        "topology": { "site": "bed", "rack": "bed", "server": tag },
        // D9-4c: the scripted storage serves one session (the default pool of 32 is the bed's)
        "exec_sessions": 1
    });
    values["identity"] = bed.identity_json();
    // a zero-plugin build has no S3 front end, and its config takes no endpoints key
    #[cfg(feature = "provider-cp-021")]
    if endpoints {
        let p = fixtures::write(
            &bed.dir,
            "endpoints.toml",
            endpoint_file().as_bytes(),
            0o644,
        );
        values["identity"]["files"]["endpoints"] = json!(p.to_str().expect("utf-8"));
    }
    #[cfg(not(feature = "provider-cp-021"))]
    let _ = endpoints;
    let sock = dir.join("run/storage/rpc.sock");
    #[cfg(feature = "provider-cp-021")]
    let mut rotate = None;
    let (storage, watch) = match storage {
        Storage::None => (None, None),
        Storage::Acceptor(fault, after) => {
            let mut s = Script::conformant(&st);
            s.fault = fault;
            s.after = after;
            (Some(acceptor::spawn(&sock, st, s)), None)
        }
        #[cfg(feature = "provider-cp-021")]
        Storage::Meta(d) => {
            let mut s = Script::meta(&st, Vec::new());
            s.policy_state = true;
            s.responder = Some(Arc::new(move |seen: &acceptor::MetaSeen, _| {
                d.respond(seen.method, &seen.namespace, &seen.body)
            }));
            (Some(acceptor::spawn(&sock, st, s)), None)
        }
        #[cfg(feature = "provider-cp-021")]
        Storage::LostThenMeta(d) => {
            let first = Script::conformant(&st);
            let mut then = Script::meta(&st, Vec::new());
            then.policy_state = true;
            then.responder = Some(Arc::new(move |seen: &acceptor::MetaSeen, _| {
                d.respond(seen.method, &seen.namespace, &seen.body)
            }));
            let both = acceptor::spawn_then(&sock, st, first, then);
            let second =
                std::thread::spawn(move || both.join().expect("harness: the acceptor thread").1);
            (Some(second), None)
        }
        #[cfg(feature = "provider-cp-021")]
        Storage::AwayThenMeta(d, away) => {
            let first = Script::conformant(&st);
            let mut then = Script::meta(&st, Vec::new());
            then.policy_state = true;
            then.responder = Some(Arc::new(move |seen: &acceptor::MetaSeen, _| {
                d.respond(seen.method, &seen.namespace, &seen.body)
            }));
            let both = acceptor::spawn_away_then(&sock, st, first, away, then);
            let second =
                std::thread::spawn(move || both.join().expect("harness: the acceptor thread").1);
            (Some(second), None)
        }
        #[cfg(feature = "provider-cp-021")]
        Storage::Rotate(d, plan) => {
            let make = move |st: &StorageId| {
                let d = Arc::clone(&d);
                let mut s = Script::meta(st, Vec::new());
                s.policy_state = true;
                s.responder = Some(Arc::new(move |seen: &acceptor::MetaSeen, _| {
                    d.respond(seen.method, &seen.namespace, &seen.body)
                }));
                s
            };
            let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let each = acceptor::spawn_each(&sock, st, make, 64, Arc::clone(&stop));
            let spki = bed.service.spki_sha256;
            let agent = RotatingAgent::spawn(&dir.join("run"), bed.member, spki, plan);
            rotate = Some((each, stop, agent));
            (None, None)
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
        #[cfg(feature = "provider-cp-021")]
        rotate,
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
        // the binary's own log, read back when it exits before READY (`Case::ready`), so a failure names its cause
        let stderr = std::fs::File::create(self.dir.join("lb.stderr")).expect("harness: lb.stderr");
        Lb(Command::new(env!("CARGO_BIN_EXE_nv-stx-lb"))
            .args(["--config", self.config.to_str().expect("utf-8")])
            .env("NOTIFY_SOCKET", notify)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(stderr)
            .spawn()
            .expect("harness: spawn nv-stx-lb"))
    }

    /// The last lines of the binary's stderr (its JSON log), for a failure message.
    fn stderr_tail(&self) -> String {
        let all = std::fs::read_to_string(self.dir.join("lb.stderr")).unwrap_or_default();
        let lines: Vec<&str> = all.lines().collect();
        lines[lines.len().saturating_sub(8)..].join("\n")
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
            if let Ok(Some(status)) = lb.0.try_wait() {
                // a READY case's exit names its cause in the run log (a fail-closed case expects it and asserts 78)
                eprintln!(
                    "lb_ready: nv-stx-lb exited {status} before READY=1 (port {}); stderr tail:\n{}",
                    self.port,
                    self.stderr_tail()
                );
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

/// The answer to an unsigned request on `lb.s3`, by build: the zero-plugin build's not-ready 503, exactly; with CP-021
/// (P5-3d-2), the S3 front end's refusal of a request with no `Authorization` (SEAM-07 §3.23, OD-S3-07): 403
/// `AccessDenied`, the same id in the header and `<RequestId>`, then a close (a head that failed `parse_head` never keeps
/// the connection), and no body for HEAD.
fn assert_unsigned_answer(response: &[u8], head: bool, id: &str) {
    if !cfg!(feature = "provider-cp-021") {
        assert_eq!(response, expected_503(head, id));
        return;
    }
    let text = String::from_utf8(response.to_vec()).expect("ascii");
    let (h, body) = text.split_once("\r\n\r\n").expect("a head");
    assert!(h.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{h}");
    assert!(h.contains("\r\nConnection: close"), "{h}");
    if head {
        assert!(body.is_empty(), "HEAD: no body: {text}");
        return;
    }
    assert!(body.contains("<Code>AccessDenied</Code>"), "{body}");
    assert!(
        body.contains(&format!("<RequestId>{id}</RequestId>")),
        "{body}"
    );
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
/// the whole 503; no SNI and an unknown SNI get access_denied; SIGTERM: STOPPING=1, GOAWAY, exit 0. With CP-021 (P5-3d-2)
/// the same unsigned requests reach the S3 front end and get its 403 `AccessDenied` instead ([`assert_unsigned_answer`]).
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
    // WP-D3-17 L2b (the SEAM-19 key owner's condition (b)): the bed's dev-* identity has no [identity.feed] here, so the
    // first STATUS= after READY names the advisory revocation_feed_unconfigured beside "serving" (never a refusal)
    assert_eq!(
        c.message(Duration::from_secs(5)).as_deref(),
        Some("STATUS=serving; advisories: revocation_feed_unconfigured")
    );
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
    assert_unsigned_answer(&get, false, &get_id);
    let head = exchange(
        &c,
        ServerName::try_from(NAME).expect("name"),
        b"HEAD /bucket/key HTTP/1.1\r\nHost: lb.bed.invalid\r\n\r\n",
    );
    let head = head.response.expect("503 then close_notify");
    let head_id = request_id(&head);
    assert_unsigned_answer(&head, true, &head_id);
    let mut put =
        b"PUT /bucket/key HTTP/1.1\r\nHost: lb.bed.invalid\r\nContent-Length: 1048576\r\n\r\n"
            .to_vec();
    put.extend(std::iter::repeat_n(0x5Au8, 64 * 1024));
    let put = exchange(&c, ServerName::try_from(NAME).expect("name"), &put);
    let put = put
        .response
        .expect("an unread body: the whole 503, then close_notify");
    let put_id = request_id(&put);
    assert_unsigned_answer(&put, false, &put_id);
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

/// L3 DENY: in the zero-plugin build (no S3 front end, the not-ready 503 only), the session lost after READY is 75
/// (never READY without a session), and no STOPPING=1. With CP-021 the lb re-establishes it instead and keeps serving
/// (`a_session_lost_after_ready_is_re_established_and_the_lb_still_serves`).
#[cfg(not(feature = "provider-cp-021"))]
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
    // WP-D3-17 L2b (the SEAM-19 key owner's condition (b)): the bed's dev-* identity without [identity.feed] may have
    // sent its advisory STATUS= after READY before the session was lost; nothing else, and never STOPPING=1
    let after: Vec<String> = std::iter::from_fn(|| c.message(Duration::from_millis(200))).collect();
    assert!(
        after
            .iter()
            .all(|m| m == "STATUS=serving; advisories: revocation_feed_unconfigured"),
        "no STOPPING=1 for a lost session: {after:?}"
    );
    assert_eq!(c.storage_report().finish_verified, Some(true));
}

/// XO order, 6 November 2026 (S1.13 on b1: a 20 s TiKV stall timed the lb's storage session out, the lb exited and S3
/// refused connections until a restart): a storage session lost after READY is re-established in its place and the lb
/// keeps serving. Storage closes the first session at once after its handshake; the lb never exits, requests in the
/// gap are refused with a 5xx (never a success), and `HEAD /own` is then 200 over the re-established session. A stop
/// still ends the lb with 0.
#[cfg(feature = "provider-cp-021")]
#[test]
fn a_session_lost_after_ready_is_re_established_and_the_lb_still_serves() {
    use double::{Cred, CredState, Double, READ_POLICY_STATE};
    let d = Arc::new(Double::new(
        vec![Cred {
            akid: OWNER_KEY.into(),
            secret: SECRET.into(),
            principal: OWNER,
            namespace: NAMESPACE,
            state: CredState::Active,
        }],
        vec![(NAMESPACE, b"own".to_vec(), OWNER)],
    ));
    let mut c = case("l17", Storage::LostThenMeta(Arc::clone(&d)), free_port());
    let mut lb = c.spawn();
    if unmapped_in("l17") {
        return unmapped_branch(&c, &mut lb);
    }
    assert!(c.ready(&mut lb, START_WAIT), "READY=1 first");
    let end = Instant::now() + Duration::from_secs(20);
    let mut gap = Vec::new();
    loop {
        assert!(
            matches!(lb.0.try_wait(), Ok(None)),
            "the lb never exits for a lost session (gap: {gap:?})"
        );
        let r = exchange(
            &c,
            ServerName::try_from(NAME).expect("name"),
            &signed_request("HEAD", "/own", SECRET),
        );
        let status = r.response.map_or_else(
            |e| format!("no response: {e}"),
            |r| split(&r).0.lines().next().unwrap_or_default().to_owned(),
        );
        if status.starts_with("HTTP/1.1 200 ") {
            break;
        }
        gap.push(status);
        assert!(
            Instant::now() < end,
            "never served again within 20 s: {gap:?}"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    eprintln!("lb_ready: l17: answers before the session was re-established: {gap:?}");
    assert!(
        gap.iter().all(|s| s.starts_with("HTTP/1.1 5")),
        "a request in the gap is refused with a 5xx, never a success or a reset: {gap:?}"
    );
    assert!(
        d.calls(READ_POLICY_STATE) >= 2,
        "served over the re-established session: authorized over its policy reads"
    );
    sigterm(&lb);
    assert_eq!(
        exit(&mut lb, Duration::from_secs(10)),
        0,
        "a stop still ends the lb"
    );
    let _ = c.storage_report();
}

/// q81 (XO, 9 November 2026; replaces #830 review MED-1's exit 75): storage goes away after READY for longer than the
/// lb's 30 s degraded point (its socket removed, so every re-establish attempt is refused), then comes back.
/// - DENY (no outage answer is a refused connection or a success): throughout the outage the lb runs, never withdraws
///   READY (no `STOPPING=1`) and answers every request on `lb.s3` with an S3 503 carrying `Retry-After`; it reports
///   itself degraded through `STATUS=`.
/// - ALLOW (served again with no restart): once storage is back, the same lb process re-forms the session and
///   `HEAD /own` is 200, its `STATUS=` back to serving, and a stop still ends it with 0.
#[cfg(feature = "provider-cp-021")]
#[test]
fn a_storage_outage_past_the_degraded_point_is_answered_503_and_served_again_without_a_restart() {
    use double::{Cred, CredState, Double};
    const AWAY: Duration = Duration::from_secs(40);
    let d = Arc::new(Double::new(
        vec![Cred {
            akid: OWNER_KEY.into(),
            secret: SECRET.into(),
            principal: OWNER,
            namespace: NAMESPACE,
            state: CredState::Active,
        }],
        vec![(NAMESPACE, b"own".to_vec(), OWNER)],
    ));
    let mut c = case(
        "l18",
        Storage::AwayThenMeta(Arc::clone(&d), AWAY),
        free_port(),
    );
    let mut lb = c.spawn();
    if unmapped_in("l18") {
        return unmapped_branch(&c, &mut lb);
    }
    assert!(c.ready(&mut lb, START_WAIT), "READY=1 first");
    let lost_at = Instant::now();
    let end = lost_at + AWAY + Duration::from_secs(30);
    let mut notes = Vec::new();
    let mut outage = 0usize;
    let mut last_503 = Duration::ZERO;
    loop {
        while let Some(m) = c.message(Duration::from_millis(1)) {
            notes.push(m);
        }
        assert!(
            matches!(lb.0.try_wait(), Ok(None)),
            "the lb never exits for a storage outage ({:?} in; notes {notes:?})",
            lost_at.elapsed()
        );
        let r = exchange(
            &c,
            ServerName::try_from(NAME).expect("name"),
            &signed_request("HEAD", "/own", SECRET),
        );
        let resp = r.response.unwrap_or_else(|e| {
            panic!(
                "a refused or broken connection {:?} into the outage: {e}",
                lost_at.elapsed()
            )
        });
        let head = split(&resp).0;
        let status = head.lines().next().unwrap_or_default().to_owned();
        if status.starts_with("HTTP/1.1 200 ") {
            break;
        }
        assert!(
            status.starts_with("HTTP/1.1 503 "),
            "an outage answer is an S3 503 ({:?} in): {head}",
            lost_at.elapsed()
        );
        // harness: the client cannot see the instant the lb marks the session lost (storage closes it at once after
        // READY), so an answer within the first second may race that marking; every later one must carry the hint
        assert!(
            lost_at.elapsed() < Duration::from_secs(1)
                || head
                    .lines()
                    .any(|l| l.to_ascii_lowercase().starts_with("retry-after: ")),
            "an outage 503 carries Retry-After ({:?} in): {head}",
            lost_at.elapsed()
        );
        outage += 1;
        last_503 = lost_at.elapsed();
        assert!(
            Instant::now() < end,
            "never served again within {:?} of storage's return: notes {notes:?}",
            end - lost_at - AWAY
        );
        std::thread::sleep(Duration::from_millis(500));
    }
    let served_at = lost_at.elapsed();
    while let Some(m) = c.message(Duration::from_millis(200)) {
        notes.push(m);
    }
    eprintln!(
        "lb_ready: l18: {outage} outage answers, the last {last_503:?} and served again {served_at:?} after the loss; \
         notes {notes:?}"
    );
    assert!(
        served_at >= AWAY,
        "served only once storage was back: {served_at:?}"
    );
    assert!(
        last_503 > Duration::from_secs(35),
        "503s are answered past the 30 s point (where the lb used to exit), not only before it: {last_503:?}"
    );
    assert!(
        !notes.iter().any(|m| m.contains("STOPPING=1")),
        "READY is never withdrawn for an outage: {notes:?}"
    );
    let degraded = notes
        .iter()
        .position(|m| m.starts_with("STATUS=degraded"))
        .unwrap_or_else(|| panic!("STATUS= reports degraded: {notes:?}"));
    assert!(
        // WP-D3-17 L2b (the SEAM-19 key owner's condition (b)): the bed's dev-* identity has no [identity.feed] here,
        // so its STATUS= carries the advisory revocation_feed_unconfigured beside "serving"
        notes[degraded..]
            .iter()
            .any(|m| m == "STATUS=serving; advisories: revocation_feed_unconfigured"),
        "STATUS= reports serving again after degraded: {notes:?}"
    );
    sigterm(&lb);
    assert_eq!(
        exit(&mut lb, Duration::from_secs(10)),
        0,
        "a stop still ends the lb"
    );
    let _ = c.storage_report();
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

/// `x-amz-date` of the host clock now (the bed clock reads the same clock, SEAM-06 OD-LK-25).
#[cfg(feature = "provider-cp-021")]
fn amz_date() -> String {
    let s = i64::try_from(now_ms() / 1000).expect("s");
    // days since the epoch to (year, month, day) (H. Hinnant's civil_from_days)
    let z = s.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    let t = s.rem_euclid(86_400);
    format!(
        "{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z",
        t / 3600,
        t / 60 % 60,
        t % 60
    )
}

/// `GET /own/k` with `Connection: close`, signed for [`OWNER_KEY`] with `secret` by the independent client signer
/// (`nv_stx_scenarios::sigv4`), never by CP-021.
#[cfg(feature = "provider-cp-021")]
fn signed_get(secret: &str) -> Vec<u8> {
    signed_request("GET", "/own/k", secret)
}

/// `method path` with `Connection: close`, signed for [`OWNER_KEY`] with `secret` by the independent client signer.
#[cfg(feature = "provider-cp-021")]
fn signed_request(method: &str, path: &str, secret: &str) -> Vec<u8> {
    use nv_stx_scenarios::sigv4::{Credentials, Payload, Request, SigningParams, UriMode, sign};
    let headers: Vec<(String, String)> = vec![
        ("host".into(), NAME.into()),
        ("connection".into(), "close".into()),
    ];
    let date = amz_date();
    let s = sign(
        &Request {
            method,
            path,
            query: "",
            headers: &headers,
            payload: Payload::Unsigned,
        },
        &SigningParams {
            region: REGION,
            service: "s3",
            amz_date: &date,
            uri_mode: UriMode::S3,
            content_sha256_header: true,
            omit_session_token: false,
        },
        &Credentials::new(OWNER_KEY, secret),
    )
    .expect("signed");
    let mut b = format!("{method} {path} HTTP/1.1\r\n").into_bytes();
    for (n, v) in headers.iter().chain(s.added_headers.iter()) {
        b.extend_from_slice(format!("{n}: {v}\r\n").as_bytes());
    }
    b.extend_from_slice(format!("Authorization: {}\r\n\r\n", s.authorization_header).as_bytes());
    b
}

/// A response's head and body as text.
#[cfg(feature = "provider-cp-021")]
fn split(response: &[u8]) -> (String, String) {
    let text = String::from_utf8(response.to_vec()).expect("ascii");
    let (h, b) = text.split_once("\r\n\r\n").expect("a head");
    (h.to_owned(), b.to_owned())
}

/// b1 warp at concurrency 2 (lane nv-stx5): storage shed a `ReadPolicyState` with `ERR_RESERVE_EXHAUSTED` (its session
/// admission was full) and the real binary answered 500 `InternalError`. Now the overload passes through: the shed GET
/// is a retryable 503 `ServiceUnavailable` that never reaches the relay, and the next GET, with storage no longer
/// shedding, is authorized and relayed.
#[cfg(feature = "provider-cp-021")]
#[test]
fn cp021_a_shed_policy_read_is_503_not_500() {
    use double::{Cred, CredState, Double, READ_POLICY_STATE, RESOLVE_READ};
    use nv_stx_errors::err;
    let mut d = Double::new(
        vec![Cred {
            akid: OWNER_KEY.into(),
            secret: SECRET.into(),
            principal: OWNER,
            namespace: NAMESPACE,
            state: CredState::Active,
        }],
        vec![(NAMESPACE, b"own".to_vec(), OWNER)],
    );
    d.policy_codes = vec![err::ERR_RESERVE_EXHAUSTED];
    let d = Arc::new(d);
    let c = case("l-shed", Storage::Meta(Arc::clone(&d)), free_port());
    let mut lb = c.spawn();
    if unmapped_in("l-shed") {
        return unmapped_branch(&c, &mut lb);
    }
    assert!(
        c.ready(&mut lb, START_WAIT),
        "READY=1 (exit: {:?})",
        lb.0.try_wait()
    );
    let shed = exchange(
        &c,
        ServerName::try_from(NAME).expect("name"),
        &signed_get(SECRET),
    );
    let shed = shed.response.expect("a response then close_notify");
    let id = request_id(&shed);
    let (h, b) = split(&shed);
    assert!(
        h.starts_with("HTTP/1.1 503 Service Unavailable\r\n"),
        "the shed read: {h}"
    );
    assert!(
        b.contains("<Code>ServiceUnavailable</Code>")
            && b.contains(&format!("<RequestId>{id}</RequestId>")),
        "the shed read: {b}"
    );
    assert_eq!(
        d.calls(READ_POLICY_STATE),
        1,
        "the shed read is not retried"
    );
    assert_eq!(
        d.calls(RESOLVE_READ),
        0,
        "a shed GET never reaches the relay"
    );
    let next = exchange(
        &c,
        ServerName::try_from(NAME).expect("name"),
        &signed_get(SECRET),
    );
    let (h, _) = split(&next.response.expect("a response then close_notify"));
    assert!(h.starts_with("HTTP/1.1 503 "), "the relay's answer: {h}");
    assert_eq!(d.calls(READ_POLICY_STATE), 3, "the next GET is authorized");
    assert_eq!(d.calls(RESOLVE_READ), 1, "the next GET reaches the relay");
    sigterm(&lb);
    assert_eq!(exit(&mut lb, Duration::from_secs(10)), 0);
}

/// P5-3d-2 (CT-S3-50, real binary; XO condition 3 PRESERVE): the dev bed starts with the bed clock
/// (`clock="system-bed"`, SEAM-06 OD-LK-25) and serves `lb.s3` through the S3 front end. On one bed and one double:
/// - DENY: the request signed with the wrong secret is 403 `SignatureDoesNotMatch`, and it never reaches
///   `ReadPolicyState`;
/// - PRESERVE: the bucket owner's signed request is authenticated (one `LookupCredential`), authorized (two
///   `ReadPolicyState`s) and, since the principal's facts are served (SEAM-03 0.32) and #735's relay is in, relayed:
///   one META `ResolveRead`, which the double (serving no read plan) answers `ERR_DEPENDENCY_UNAVAILABLE`, so the
///   client gets the relay's 503 `ServiceUnavailable`, the same id in the header and `<RequestId>`.
#[cfg(feature = "provider-cp-021")]
#[test]
fn cp021_a_signed_request_is_authorized_by_the_real_binary() {
    use double::{Cred, CredState, Double, LOOKUP_CREDENTIAL, READ_POLICY_STATE, RESOLVE_READ};
    let d = Arc::new(Double::new(
        vec![Cred {
            akid: OWNER_KEY.into(),
            secret: SECRET.into(),
            principal: OWNER,
            namespace: NAMESPACE,
            state: CredState::Active,
        }],
        vec![(NAMESPACE, b"own".to_vec(), OWNER)],
    ));
    let c = case("l10", Storage::Meta(Arc::clone(&d)), free_port());
    let mut lb = c.spawn();
    if unmapped_in("l10") {
        return unmapped_branch(&c, &mut lb);
    }
    assert!(
        c.ready(&mut lb, START_WAIT),
        "READY=1 (exit: {:?})",
        lb.0.try_wait()
    );
    // DENY
    let bad = exchange(
        &c,
        ServerName::try_from(NAME).expect("name"),
        &signed_get("not-the-secret"),
    );
    let (h, b) = split(&bad.response.expect("a response then close_notify"));
    assert!(h.starts_with("HTTP/1.1 403 Forbidden\r\n"), "DENY: {h}");
    assert!(
        b.contains("<Code>SignatureDoesNotMatch</Code>"),
        "DENY: {b}"
    );
    assert_eq!(
        d.calls(READ_POLICY_STATE),
        0,
        "DENY: a bad signature never reaches authorization"
    );
    // PRESERVE
    let lookups = d.calls(LOOKUP_CREDENTIAL);
    let good = exchange(
        &c,
        ServerName::try_from(NAME).expect("name"),
        &signed_get(SECRET),
    );
    let good = good.response.expect("a response then close_notify");
    let id = request_id(&good);
    let (h, b) = split(&good);
    assert!(
        h.starts_with("HTTP/1.1 503 Service Unavailable\r\n"),
        "PRESERVE: {h}"
    );
    assert!(
        b.contains("<Code>ServiceUnavailable</Code>")
            && b.contains(&format!("<RequestId>{id}</RequestId>")),
        "PRESERVE: the relay's answer to the double's ResolveRead: {b}"
    );
    assert_eq!(
        d.calls(RESOLVE_READ),
        1,
        "PRESERVE: the authorized GET reached the relay"
    );
    assert!(
        d.calls(LOOKUP_CREDENTIAL) <= lookups + 1,
        "at most one lookup (the grant may be cached from the DENY)"
    );
    // P5-3d-3a: one authorized request is exactly two policy reads (bucket-ID discovery, then the decision's keys)
    assert_eq!(
        d.calls(READ_POLICY_STATE),
        2,
        "PRESERVE: authorized once, over its two reads"
    );
    sigterm(&lb);
    assert_eq!(exit(&mut lb, Duration::from_secs(10)), 0);
}

/// #735 follow-up (real binary): an authorized GET of a key storage does not hold is `404 NoSuchKey`, never a 500. The
/// double answers the relay's `ResolveRead` as storage's acceptor frames a miss (`meta_status_for`: status `NOT_FOUND`):
/// first with SEAM-03 §3.16 item (f)'s `ERR_CONCEALED_NOT_FOUND`, then with the object path's `IO_NOT_FOUND`. Both GETs
/// reach the relay (one `ResolveRead` each) and render the same `NoSuchKey`, with the response's own request id.
#[cfg(feature = "provider-cp-021")]
#[test]
fn cp021_an_authorized_get_of_a_missing_key_is_404_no_such_key() {
    use double::{Cred, CredState, Double, RESOLVE_READ};
    use nv_stx_errors::{err, io};
    let d = Arc::new(Double::new(
        vec![Cred {
            akid: OWNER_KEY.into(),
            secret: SECRET.into(),
            principal: OWNER,
            namespace: NAMESPACE,
            state: CredState::Active,
        }],
        vec![(NAMESPACE, b"own".to_vec(), OWNER)],
    ));
    d.resolve_codes
        .lock()
        .unwrap()
        .extend([err::ERR_CONCEALED_NOT_FOUND, io::IO_NOT_FOUND]);
    let c = case("l13", Storage::Meta(Arc::clone(&d)), free_port());
    let mut lb = c.spawn();
    if unmapped_in("l13") {
        return unmapped_branch(&c, &mut lb);
    }
    assert!(
        c.ready(&mut lb, START_WAIT),
        "READY=1 (exit: {:?})",
        lb.0.try_wait()
    );
    for (n, what) in [(1, "ERR_CONCEALED_NOT_FOUND"), (2, "IO_NOT_FOUND")] {
        let got = exchange(
            &c,
            ServerName::try_from(NAME).expect("name"),
            &signed_get(SECRET),
        );
        let got = got.response.expect("a response then close_notify");
        let id = request_id(&got);
        let (h, b) = split(&got);
        assert!(h.starts_with("HTTP/1.1 404 Not Found\r\n"), "{what}: {h}");
        assert!(
            b.contains("<Code>NoSuchKey</Code>")
                && b.contains(&format!("<RequestId>{id}</RequestId>")),
            "{what}: {b}"
        );
        assert_eq!(
            d.calls(RESOLVE_READ),
            n,
            "{what}: the GET reached the relay"
        );
    }
    sigterm(&lb);
    assert_eq!(exit(&mut lb, Duration::from_secs(10)), 0);
}

/// #748 follow-up (real binary): an authorized GET whose `ResolveRead` storage refuses with `code` (framed as storage's
/// acceptor frames it, `meta_status_for`) is answered `503 ServiceUnavailable` with the response's own request id, and
/// reaches the relay exactly once.
#[cfg(feature = "provider-cp-021")]
fn a_retryable_resolve_refusal_is_503(tag: &str, code: nv_stx_errors::ErrorCode) {
    use double::{Cred, CredState, Double, RESOLVE_READ};
    let d = Arc::new(Double::new(
        vec![Cred {
            akid: OWNER_KEY.into(),
            secret: SECRET.into(),
            principal: OWNER,
            namespace: NAMESPACE,
            state: CredState::Active,
        }],
        vec![(NAMESPACE, b"own".to_vec(), OWNER)],
    ));
    d.resolve_codes.lock().unwrap().push(code);
    let c = case(tag, Storage::Meta(Arc::clone(&d)), free_port());
    let mut lb = c.spawn();
    if unmapped_in(tag) {
        return unmapped_branch(&c, &mut lb);
    }
    assert!(
        c.ready(&mut lb, START_WAIT),
        "READY=1 (exit: {:?})",
        lb.0.try_wait()
    );
    let got = exchange(
        &c,
        ServerName::try_from(NAME).expect("name"),
        &signed_get(SECRET),
    );
    let got = got.response.expect("a response then close_notify");
    let id = request_id(&got);
    let (h, b) = split(&got);
    let what = code.name().unwrap_or("an unregistered code");
    assert!(
        h.starts_with("HTTP/1.1 503 Service Unavailable\r\n"),
        "{what}: {h}"
    );
    assert!(
        b.contains("<Code>ServiceUnavailable</Code>")
            && b.contains(&format!("<RequestId>{id}</RequestId>")),
        "{what}: {b}"
    );
    assert_eq!(
        d.calls(RESOLVE_READ),
        1,
        "{what}: the GET reached the relay"
    );
    sigterm(&lb);
    assert_eq!(exit(&mut lb, Duration::from_secs(10)), 0);
}

/// SEAM-03 §3.16 item (f), OD-MD-32: the verified context no longer holds at the read timestamp. Retryable 503, not 500.
#[cfg(feature = "provider-cp-021")]
#[test]
fn cp021_a_get_whose_policy_changed_is_503() {
    a_retryable_resolve_refusal_is_503("l14", nv_stx_errors::auz::AUZ_POLICY_CHANGED);
}

/// SEAM-03 §3.16 item (f) step 5: storage has no trusted time. Retryable 503, not 500.
#[cfg(feature = "provider-cp-021")]
#[test]
fn cp021_a_get_without_trusted_time_is_503() {
    a_retryable_resolve_refusal_is_503("l15", nv_stx_errors::auz::AUZ_TIME_UNTRUSTED);
}

/// P5-3d-2 (SEAM-07 0.7 §3.2 interim, SEAM-03 OD-MD-29): with no endpoint fixture the front end's directory is empty,
/// so an SNI the leaf covers is a post-handshake 421, never a default namespace (DENY); the same bed with the fixture
/// reaches the front end (PRESERVE: `ready_then_the_503_then_sigterm_stops_cleanly`'s 403).
#[cfg(feature = "provider-cp-021")]
#[test]
fn cp021_without_the_endpoint_fixture_every_request_is_421() {
    let c = case_with(
        "l11",
        Storage::Acceptor(Fault::None, After::HoldUntilEof),
        free_port(),
        false,
    );
    let mut lb = c.spawn();
    if unmapped_in("l11") {
        return unmapped_branch(&c, &mut lb);
    }
    assert!(
        c.ready(&mut lb, START_WAIT),
        "READY=1 (exit: {:?})",
        lb.0.try_wait()
    );
    let r = exchange(
        &c,
        ServerName::try_from(NAME).expect("name"),
        &signed_get(SECRET),
    );
    let r = r.response.expect("a response then close_notify");
    let id = request_id(&r);
    let (h, b) = split(&r);
    assert!(h.starts_with("HTTP/1.1 421 "), "DENY: {h}");
    assert!(h.contains("\r\nConnection: close"), "{h}");
    assert!(b.contains(&format!("<RequestId>{id}</RequestId>")), "{b}");
    sigterm(&lb);
    assert_eq!(exit(&mut lb, Duration::from_secs(10)), 0);
}

/// HeadBucket (SEAM-07 §3.8 row 4, warp's `BucketExists`) through the real binary, `s3:ListBucket` on the bucket
/// (SEAM-14 §3.10), one bed and one double holding `own` (the caller's) and `theirs` (another principal's), both in the
/// endpoint's namespace:
/// - ALLOW: `HEAD /own` is `200` with no body, `x-amz-bucket-region` = the endpoint's signing region and the request
///   id, and never reaches storage's `ResolveRead`;
/// - DENY: `HEAD /theirs` is `403`, refused by the owner-only evaluator after its policy reads;
/// - absent: `HEAD /none` is `404` (`ERR_CONCEALED_NOT_FOUND` renders `NoSuchBucket`, head only).
#[cfg(feature = "provider-cp-021")]
#[test]
fn cp021_head_bucket_is_200_for_the_owner_403_for_another_404_for_none() {
    use double::{Cred, CredState, Double, READ_POLICY_STATE, RESOLVE_READ};
    const OTHER: [u8; 16] = [0x52; 16];
    let d = Arc::new(Double::new(
        vec![Cred {
            akid: OWNER_KEY.into(),
            secret: SECRET.into(),
            principal: OWNER,
            namespace: NAMESPACE,
            state: CredState::Active,
        }],
        vec![
            (NAMESPACE, b"own".to_vec(), OWNER),
            (NAMESPACE, b"theirs".to_vec(), OTHER),
        ],
    ));
    let c = case("l16", Storage::Meta(Arc::clone(&d)), free_port());
    let mut lb = c.spawn();
    if unmapped_in("l16") {
        return unmapped_branch(&c, &mut lb);
    }
    assert!(
        c.ready(&mut lb, START_WAIT),
        "READY=1 (exit: {:?})",
        lb.0.try_wait()
    );
    let head = |path: &str| {
        let r = exchange(
            &c,
            ServerName::try_from(NAME).expect("name"),
            &signed_request("HEAD", path, SECRET),
        );
        let r = r.response.expect("a response then close_notify");
        let id = request_id(&r);
        let (h, b) = split(&r);
        (h, b, id)
    };
    // ALLOW
    let (h, b, id) = head("/own");
    // render::reason gives 200 an empty phrase, which HTTP/1.1 allows
    assert!(h.starts_with("HTTP/1.1 200 \r\n"), "ALLOW: {h}");
    assert!(
        h.contains(&format!("\r\nx-amz-bucket-region: {REGION}")),
        "ALLOW: the region: {h}"
    );
    assert!(id.starts_with("rq_"), "ALLOW: the request id: {h}");
    assert!(b.is_empty(), "ALLOW: a HEAD has no body: {b}");
    let reads = d.calls(READ_POLICY_STATE);
    assert!(reads >= 2, "ALLOW: authorized over its policy reads");
    // DENY
    let (h, b, _) = head("/theirs");
    assert!(h.starts_with("HTTP/1.1 403 Forbidden\r\n"), "DENY: {h}");
    assert!(b.is_empty(), "DENY: head only: {b}");
    assert!(
        d.calls(READ_POLICY_STATE) >= reads + 2,
        "DENY: refused by authorization, after the decision's reads"
    );
    // absent
    let (h, b, _) = head("/none");
    assert!(h.starts_with("HTTP/1.1 404 Not Found\r\n"), "absent: {h}");
    assert!(b.is_empty(), "absent: head only: {b}");
    assert_eq!(d.calls(RESOLVE_READ), 0, "HeadBucket never reads an object");
    sigterm(&lb);
    assert_eq!(exit(&mut lb, Duration::from_secs(10)), 0);
}

/// WP-D3-17 L2: a storage double whose every `ResolveRead` is a miss (`IO_NOT_FOUND`): an authorized GET that reaches
/// storage answers `404 NoSuchKey`.
#[cfg(feature = "provider-cp-021")]
fn l2_double() -> Arc<double::Double> {
    use double::{Cred, CredState, Double};
    let d = Arc::new(Double::new(
        vec![Cred {
            akid: OWNER_KEY.into(),
            secret: SECRET.into(),
            principal: OWNER,
            namespace: NAMESPACE,
            state: CredState::Active,
        }],
        vec![(NAMESPACE, b"own".to_vec(), OWNER)],
    ));
    d.resolve_codes
        .lock()
        .unwrap()
        .extend([nv_stx_errors::io::IO_NOT_FOUND; 64]);
    d
}

/// lb_ready L2 stop race (XO, 17 November 2026): the indices of the sessions the test holds to a whole handshake, in
/// order: every session accepted before `stop_at` (the SIGTERM request), and any session with no accept time. A session
/// the lb began at or after the stop was requested may be cut short by the stop and is excused.
#[cfg(feature = "provider-cp-021")]
fn l2_owed(sessions: &[Report], stop_at: Instant) -> Vec<usize> {
    (0..sessions.len())
        .filter(|&i| sessions[i].accepted_at.is_none_or(|a| a < stop_at))
        .collect()
}

/// The owed sessions ([`l2_owed`]) whose handshake is not whole (no HELLO, or a HELLO_FINISH proof not verified).
#[cfg(feature = "provider-cp-021")]
fn l2_unwhole(sessions: &[Report], stop_at: Instant) -> Vec<usize> {
    l2_owed(sessions, stop_at)
        .into_iter()
        .filter(|&i| !(sessions[i].hello_seen && sessions[i].finish_verified == Some(true)))
        .collect()
}

/// One stderr line per session (accepted and handshake-complete times, relative to the stop request) and the stop
/// itself, so a red run of the L2 test carries the timing that confirms or refutes the stop-race reading.
#[cfg(feature = "provider-cp-021")]
fn l2_log_sessions(case: &str, sessions: &[Report], stop_at: Instant) {
    let rel = |t: Option<Instant>| {
        t.map_or_else(
            || "none".to_owned(),
            |t| {
                if t >= stop_at {
                    format!("stop+{}ms", (t - stop_at).as_millis())
                } else {
                    format!("stop-{}ms", (stop_at - t).as_millis())
                }
            },
        )
    };
    eprintln!(
        "lb_ready: {case}: SIGTERM requested at stop+0ms; {} sessions",
        sessions.len()
    );
    for (i, s) in sessions.iter().enumerate() {
        eprintln!(
            "lb_ready: {case}: session {i}: accepted {} handshake {} hello {} finish {:?} goaway {}",
            rel(s.accepted_at),
            rel(s.handshake_at),
            s.hello_seen,
            s.finish_verified,
            s.goaway
        );
    }
}

/// The stop-race rule itself (XO, 17 November 2026): an incomplete session begun BEFORE the stop still fails the L2
/// test, a session begun after it is excused, and a whole session is never reported.
#[cfg(feature = "provider-cp-021")]
#[test]
fn l2_an_incomplete_session_begun_before_the_stop_still_fails() {
    let stop_at = Instant::now();
    let before = stop_at
        .checked_sub(Duration::from_secs(1))
        .expect("harness: an instant 1 s back");
    let after = stop_at + Duration::from_millis(5);
    let whole = |at| Report {
        accepted_at: Some(at),
        hello_seen: true,
        finish_verified: Some(true),
        ..Report::default()
    };
    let cut = |at| Report {
        accepted_at: Some(at),
        hello_seen: true,
        ..Report::default()
    };
    // a cut session begun before the stop: owed, and reported
    let s = [whole(before), cut(before), whole(before)];
    assert_eq!(l2_owed(&s, stop_at), vec![0, 1, 2]);
    assert_eq!(l2_unwhole(&s, stop_at), vec![1]);
    // a cut session begun after the stop: excused
    let s = [whole(before), whole(before), cut(after)];
    assert_eq!(l2_owed(&s, stop_at), vec![0, 1]);
    assert_eq!(l2_unwhole(&s, stop_at), Vec::<usize>::new());
    // a session with no accept time is never excused
    let s = [Report {
        hello_seen: true,
        ..Report::default()
    }];
    assert_eq!(l2_unwhole(&s, stop_at), vec![0]);
}

/// WP-D3-17 L2: one authorized GET through `c`'s lb: it reached storage (`404 NoSuchKey` from the double's miss).
#[cfg(feature = "provider-cp-021")]
fn l2_get_reaches_storage(c: &Case, when: &str) {
    let got = exchange(
        c,
        ServerName::try_from(NAME).expect("name"),
        &signed_get(SECRET),
    );
    let got = got.response.expect("a response then close_notify");
    let (h, b) = split(&got);
    assert!(
        h.starts_with("HTTP/1.1 404 Not Found\r\n") && b.contains("<Code>NoSuchKey</Code>"),
        "{when}: the GET reached storage: {h} {b}"
    );
}

/// WP-D3-17 L2 ALLOW, make-before-break on the real binary (scaled TTLs: each decision lives 4 s and the fake agent
/// issues a new one every 2 s, the agent's renewal at half the lifetime here, so the lb's poll every second sees it
/// well before the old `not_after`). Across several TTLs: the start takes the agent's decision; each refreshed decision
/// gets a new storage session whose HELLO carries exactly that decision, in order; every replaced session receives a
/// GOAWAY (drained, then closed); an authorized GET every second keeps reaching storage (the dispatch moves to the new
/// session); the lb never logs a lost session and stops cleanly. DENY pair: the next test.
#[cfg(feature = "provider-cp-021")]
#[test]
fn l2_the_lb_re_forms_its_session_on_each_refreshed_decision_and_keeps_serving() {
    let d = l2_double();
    let plan = Rotation {
        period_ms: 2000,
        life_ms: 4000,
        last: u64::MAX,
    };
    let mut c = case(
        "l2-rotate",
        Storage::Rotate(Arc::clone(&d), plan),
        free_port(),
    );
    let mut lb = c.spawn();
    if unmapped_in("l2-rotate") {
        return unmapped_branch(&c, &mut lb);
    }
    assert!(
        c.ready(&mut lb, START_WAIT),
        "READY=1 (exit: {:?})",
        lb.0.try_wait()
    );
    // three TTLs (12 s): a GET every second, each through whichever session is current
    let end = Instant::now() + Duration::from_secs(12);
    let mut n = 0;
    while Instant::now() < end {
        l2_get_reaches_storage(&c, &format!("GET {n}"));
        n += 1;
        std::thread::sleep(Duration::from_secs(1));
    }
    assert!(
        lb.0.try_wait().expect("try_wait").is_none(),
        "the lb keeps running"
    );
    // the stop's request time: a session the lb began at or after it may be cut short by the stop (l2_owed)
    let stop_at = Instant::now();
    sigterm(&lb);
    assert_eq!(exit(&mut lb, Duration::from_secs(10)), 0);
    let (each, stop, agent) = c.rotate.take().expect("rotation");
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    let sessions = each.join().expect("harness: the acceptor thread");
    let served = agent.stop();
    let log = std::fs::read_to_string(c.dir.join("lb.stderr")).unwrap_or_default();
    l2_log_sessions("l2-rotate", &sessions, stop_at);
    let owed = l2_owed(&sessions, stop_at);
    assert!(
        owed.len() >= 4,
        "at least three re-forms in three TTLs: {} sessions begun before the stop ({} in all); log tail: {}",
        owed.len(),
        sessions.len(),
        c.stderr_tail()
    );
    assert_eq!(
        l2_unwhole(&sessions, stop_at),
        Vec::<usize>::new(),
        "every session begun before the stop has a whole handshake (times above)"
    );
    for i in owed {
        let s = &sessions[i];
        assert_eq!(
            s.lb_admission_result, served[i],
            "session {i}: its HELLO carries decision {i}, in order"
        );
        assert!(s.goaway, "session {i}: drained and closed with a GOAWAY");
    }
    assert!(
        log.contains("the lb's service decision is the agent's"),
        "the start took the agent's decision; {}",
        c.stderr_tail()
    );
    assert!(
        log.matches("re-formed on the refreshed service decision")
            .count()
            >= 3,
        "{}",
        c.stderr_tail()
    );
    assert!(
        !log.contains("lost after READY"),
        "no session was lost: {}",
        c.stderr_tail()
    );
}

/// WP-D3-17 L2 DENY, the lb side of a revoked card: the fake agent stops renewing after its first decision (as the
/// agent does once the verifier refuses), and the lb never forms a session on a decision that is not current: one
/// session in the whole run, on decision 0, which the lb keeps until storage refuses it (storage's per-dispatch
/// `not_after` check is the storage side's test). ALLOW pair: the previous test.
#[cfg(feature = "provider-cp-021")]
#[test]
fn l2_an_lb_whose_decision_stops_refreshing_forms_no_new_session() {
    let d = l2_double();
    let plan = Rotation {
        period_ms: 1000,
        life_ms: 3000,
        last: 0,
    };
    let mut c = case(
        "l2-stale",
        Storage::Rotate(Arc::clone(&d), plan),
        free_port(),
    );
    let mut lb = c.spawn();
    if unmapped_in("l2-stale") {
        return unmapped_branch(&c, &mut lb);
    }
    assert!(
        c.ready(&mut lb, START_WAIT),
        "READY=1 (exit: {:?})",
        lb.0.try_wait()
    );
    l2_get_reaches_storage(&c, "before the decision expires");
    // past two lifetimes: polls answered with the same decision only
    std::thread::sleep(Duration::from_secs(6));
    sigterm(&lb);
    assert_eq!(exit(&mut lb, Duration::from_secs(10)), 0);
    let (each, stop, agent) = c.rotate.take().expect("rotation");
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    let sessions = each.join().expect("harness: the acceptor thread");
    let served = agent.stop();
    let log = std::fs::read_to_string(c.dir.join("lb.stderr")).unwrap_or_default();
    assert_eq!(served.len(), 1, "harness: the agent never renewed");
    assert_eq!(
        sessions.len(),
        1,
        "DENY: no session re-formed without a refreshed decision; {}",
        c.stderr_tail()
    );
    assert_eq!(sessions[0].lb_admission_result, served[0]);
    assert!(!log.contains("re-formed on the refreshed service decision"));
}
