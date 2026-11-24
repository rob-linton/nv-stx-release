//! The exporter against local collectors (S4.22 S2b-2): CT-NET-19 unit (deny and allow), the profile-v1 retries,
//! the producer-epoch re-anchor, and the configuration rules. Collectors are TLS 1.3 servers on 127.0.0.1 with an
//! in-memory test CA (rcgen); every OTLP body they receive is decoded with the profile's own messages.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::sync::atomic::{AtomicU64, AtomicUsize};
use std::thread::JoinHandle;

use nv_stx_net::egress::{EgressPermit, ResolvedDestination};
use nv_stx_telemetry::audit::proto::ScopeKind;
use nv_stx_telemetry::export::otlp::proto::{ExportMetricsServiceRequest, metric};
use nv_stx_telemetry::export::prometheus::{ExportScope, Family, Number, Sample, Value};
use nv_stx_telemetry::export::sink::{SinkSet, SinkSpec};
use nv_stx_telemetry::metric::metrics;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

use super::*;

/// A test CA and a server leaf for 127.0.0.1 (an IP SAN) and `collector.test`.
struct Pki {
    ca: CertificateDer<'static>,
    leaf: CertificateDer<'static>,
    key: PrivatePkcs8KeyDer<'static>,
}

fn pki() -> Pki {
    let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::DigitalSignature,
    ];
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "cp-006 test collector CA");
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer = rcgen::Issuer::new(ca_params, ca_key);
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut p =
        rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned(), "collector.test".to_owned()])
            .unwrap();
    p.is_ca = rcgen::IsCa::ExplicitNoCa;
    p.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let leaf = p.signed_by(&key, &issuer).unwrap();
    Pki {
        ca: ca.der().clone(),
        leaf: leaf.der().clone(),
        key: PrivatePkcs8KeyDer::from(key.serialize_der()),
    }
}

/// One request a collector received: its head and body.
#[derive(Clone, Debug)]
struct Received {
    head: String,
    body: Vec<u8>,
}

/// A TLS 1.3 collector on 127.0.0.1 that answers each connection with the next scripted response, then closes.
struct Collector {
    port: u16,
    seen: Arc<Mutex<Vec<Received>>>,
    thread: JoinHandle<()>,
}

fn read_request(s: &mut impl Read) -> Option<Received> {
    let mut buf = Vec::new();
    let head_end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        let mut b = [0u8; 1024];
        let n = s.read(&mut b).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&b[..n]);
    };
    let head = String::from_utf8(buf[..head_end].to_vec()).ok()?;
    let len: usize = head
        .lines()
        .find_map(|l| l.strip_prefix("Content-Length: "))
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0);
    let mut body = buf[head_end + 4..].to_vec();
    while body.len() < len {
        let mut b = [0u8; 4096];
        let n = s.read(&mut b).ok()?;
        if n == 0 {
            return None;
        }
        body.extend_from_slice(&b[..n]);
    }
    Some(Received { head, body })
}

/// How long a collector waits for each scripted connection.
const ACCEPT_WAIT: Duration = Duration::from_secs(10);

/// The next connection on the non-blocking `l`, or `None` when none arrives within `wait`.
fn accept_within(l: &TcpListener, wait: Duration) -> Option<std::net::TcpStream> {
    let until = std::time::Instant::now() + wait;
    loop {
        match l.accept() {
            Ok((tcp, _)) => return Some(tcp),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if std::time::Instant::now() >= until {
                    return None;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => return None,
        }
    }
}

fn collector(pki: &Pki, script: Vec<Vec<u8>>) -> Collector {
    collector_on(pki, TcpListener::bind("127.0.0.1:0").unwrap(), script)
}

/// A scripted collector on the listener `l` (S4.22 S3: a collector that comes back on the port it was down on).
fn collector_on(pki: &Pki, l: TcpListener, script: Vec<Vec<u8>>) -> Collector {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![pki.leaf.clone()],
            PrivateKeyDer::Pkcs8(pki.key.clone_key()),
        )
        .unwrap();
    cfg.max_early_data_size = 0;
    let cfg = Arc::new(cfg);
    let port = l.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s2 = Arc::clone(&seen);
    // a scripted connection that never comes ends the collector within ACCEPT_WAIT, so the test's assertions on what it
    // saw fail instead of the join hanging
    l.set_nonblocking(true).unwrap();
    let thread = std::thread::spawn(move || {
        for answer in script {
            let Some(tcp) = accept_within(&l, ACCEPT_WAIT) else {
                return;
            };
            tcp.set_nonblocking(false).unwrap();
            tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            let conn = rustls::ServerConnection::new(Arc::clone(&cfg)).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, tcp);
            if let Some(r) = read_request(&mut tls) {
                s2.lock().unwrap().push(r);
                let _ = tls.write_all(&answer);
                tls.conn.send_close_notify();
                let _ = tls.flush();
            }
        }
    });
    Collector { port, seen, thread }
}

fn answer(status: &str, extra: &str, ctype: Option<&str>, body: &[u8]) -> Vec<u8> {
    let mut a = format!("HTTP/1.1 {status}\r\n{extra}");
    if let Some(c) = ctype {
        a.push_str(&format!("Content-Type: {c}\r\n"));
    }
    a.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    let mut a = a.into_bytes();
    a.extend_from_slice(body);
    a
}

fn ok() -> Vec<u8> {
    answer("200 OK", "", Some(otlp::CONTENT_TYPE), b"")
}

/// A test policy that admits only loopback addresses (the collectors here) and counts its permits: the production
/// policy never admits loopback, so the ALLOW half runs under this one while every DENY half runs under production.
#[derive(Default)]
struct LoopbackOnly {
    permits: AtomicUsize,
}

impl EgressPolicy for LoopbackOnly {
    fn authorize(
        &self,
        _owner: &EgressOwner,
        dest: &ResolvedDestination,
    ) -> Result<EgressPermit, NetError> {
        if dest.addr().ip().is_loopback() {
            self.permits.fetch_add(1, Ordering::SeqCst);
            return Ok(EgressPermit::for_resolved(dest));
        }
        Err(NetError::EgressDenied {
            reason: nv_stx_net::error::EgressDenial::Forbidden,
        })
    }
}

/// The production policy, with a count of the addresses it admitted (each admitted address is dialled).
#[derive(Default)]
struct CountedProduction {
    permits: AtomicUsize,
}

impl EgressPolicy for CountedProduction {
    fn authorize(
        &self,
        owner: &EgressOwner,
        dest: &ResolvedDestination,
    ) -> Result<EgressPermit, NetError> {
        let r = egress::ProductionPolicy.authorize(owner, dest);
        if r.is_ok() {
            self.permits.fetch_add(1, Ordering::SeqCst);
        }
        r
    }
}

/// A resolver that answers `ips` at the asked port.
struct Stub(Vec<IpAddr>);

impl Resolve for Stub {
    fn resolve(&self, _name: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
        Ok(self.0.iter().map(|ip| SocketAddr::new(*ip, port)).collect())
    }
}

/// A test environment: the wall clock reads `clock` (ns), the monotonic clock `mono` (ms), and waits are recorded
/// instead of slept.
struct Env {
    env: ExportEnv,
    clock: Arc<AtomicU64>,
    mono: Arc<AtomicU64>,
    waits: Arc<Mutex<Vec<Duration>>>,
}

impl Env {
    /// Moves both fake clocks on by `d`.
    fn advance(&self, d: Duration) {
        let ms = u64::try_from(d.as_millis()).unwrap();
        self.mono.fetch_add(ms, Ordering::SeqCst);
        self.clock.fetch_add(ms * 1_000_000, Ordering::SeqCst);
    }
}

fn test_env(
    policy: Arc<dyn EgressPolicy>,
    resolver: Arc<dyn Resolve>,
    ca: &CertificateDer<'static>,
) -> Env {
    let clock = Arc::new(AtomicU64::new(2_000_000_000_000_000_000));
    let mono = Arc::new(AtomicU64::new(0));
    let waits = Arc::new(Mutex::new(Vec::new()));
    let (c, m, w) = (Arc::clone(&clock), Arc::clone(&mono), Arc::clone(&waits));
    Env {
        env: ExportEnv {
            policy,
            resolver,
            tls: client_config(ClientTlsPolicy::External, std::slice::from_ref(ca))
                .ok()
                .map(Arc::new),
            wall_ns: Arc::new(move || c.load(Ordering::SeqCst)),
            mono: Arc::new(move || Duration::from_millis(m.load(Ordering::SeqCst))),
            sleep: Arc::new(move |d| w.lock().unwrap().push(d)),
            backoff: Backoff::PROFILE_V1,
            io_timeout: Duration::from_secs(10),
        },
        clock,
        mono,
        waits,
    }
}

/// A loopback port nothing listens on: a collector that is down (every dial is refused).
///
/// It is chosen below the kernel's ephemeral range, which no `bind(0)` or `connect()` in any test process is ever given.
/// An ephemeral down port, once freed, could be handed to a parallel test's collector: the down test's dials (made under
/// its own CA) then failed TLS there but used up that collector's one scripted connection, and its own client was
/// refused (the arm64 flake on main 1271f1a6a0: `deliver_audit_received_never_advances` read `Retry(None)` for
/// `Received`).
fn down_port() -> u16 {
    let low = ephemeral_low();
    assert!(
        low > DOWN_PORT_FLOOR + 1000,
        "ephemeral range starts at {low}"
    );
    let span = u32::from(low - DOWN_PORT_FLOOR);
    // a random start (std's per-process hash keys), so tests in parallel processes rarely pick the same port
    let seed = {
        use std::hash::{BuildHasher, Hasher};
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        h.write_u32(std::process::id());
        u32::try_from(h.finish() >> 32).unwrap_or(0)
    };
    (0..span)
        .map(|i| DOWN_PORT_FLOOR + u16::try_from((seed.wrapping_add(i)) % span).unwrap())
        .find(|p| TcpListener::bind(("127.0.0.1", *p)).is_ok())
        .expect("a free port below the ephemeral range")
}

/// The lowest port [`down_port`] picks.
const DOWN_PORT_FLOOR: u16 = 10_000;

/// The first port of the kernel's ephemeral range (Linux; the default 32768 elsewhere).
fn ephemeral_low() -> u16 {
    std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse().ok())
        .unwrap_or(32_768)
}

/// The arm64 flake on main 1271f1a6a0 ([`down_port`]): a down port is never one the kernel can hand to a collector's
/// `bind(0)`, in this process or another.
#[test]
fn a_down_port_is_below_the_ephemeral_range() {
    let low = ephemeral_low();
    for _ in 0..8 {
        let p = down_port();
        assert!((DOWN_PORT_FLOOR..low).contains(&p), "{p} not below {low}");
    }
}

/// The `CONFIG_APPLY` body of one `otlp` metrics sink `otel` at `endpoint`.
fn config_body(endpoint: &str) -> Vec<u8> {
    let specs = [SinkSpec {
        name: "otel",
        kind: "otlp",
        endpoint,
        planes: &["metrics"],
        audit_ack: "none",
    }];
    let set = SinkSet::configure(ScopeKind::System, &specs).unwrap();
    channel::encode_config(&set)
}

/// An exporter at `generation` with one `otlp` metrics sink `otel` at `endpoint`.
fn exporter(endpoint: &str, generation: u64) -> Mutex<Exporter> {
    let mut e = Exporter::default();
    assert_eq!(
        e.apply(generation, &config_body(endpoint)),
        ApplyOutcome::Applied { sinks: 1 }
    );
    Mutex::new(e)
}

/// A snapshot body of `producer`: the agent's cpu counter (a cumulative point, so it carries the epoch) and memory.
fn snapshot(producer: u64) -> Vec<u8> {
    let families = [
        Family {
            desc: &metrics::CORE_CPU_SECONDS_TOTAL,
            samples: vec![Sample {
                scope: ExportScope::System,
                labels: vec![("service", "agent".to_owned())],
                value: Value::Counter(Number::F64(1.5)),
            }],
        },
        Family {
            desc: &metrics::CORE_MEMORY_BYTES,
            samples: vec![Sample {
                scope: ExportScope::System,
                labels: vec![("service", "agent".to_owned()), ("kind", "rss".to_owned())],
                value: Value::Gauge(Number::U64(4096)),
            }],
        },
    ];
    channel::encode_snapshot(producer, "nv-stx-agent", "node-1", &families)
}

fn status(e: &Mutex<Exporter>) -> SinkStatus {
    lock(e).status().remove(0)
}

/// The `(start, time)` of the cumulative cpu point in a posted body.
fn cpu_times(body: &[u8]) -> (u64, u64) {
    let r = ExportMetricsServiceRequest::decode(body).unwrap();
    let m = r.resource_metrics[0].scope_metrics[0]
        .metrics
        .iter()
        .find(|m| m.name == "nvstx_core_cpu_seconds_total")
        .unwrap();
    let Some(metric::Data::Sum(s)) = &m.data else {
        panic!("a counter is a Sum")
    };
    (
        s.data_points[0].start_time_unix_nano,
        s.data_points[0].time_unix_nano,
    )
}

/// A listener that only counts the connections made to it.
fn counting_listener() -> (TcpListener, u16) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    l.set_nonblocking(true).unwrap();
    (l, port)
}

fn accepts(l: &TcpListener) -> usize {
    let mut n = 0;
    while l.accept().is_ok() {
        n += 1;
    }
    n
}

/// CT-NET-19 unit, ALLOW: the granted collector receives one profile-v1 batch (`POST /v1/metrics`,
/// `application/x-protobuf`, a body that decodes as `ExportMetricsServiceRequest` with the node's series), and the
/// sink's status counts it with its time.
#[test]
fn ct_net_19_allow_a_granted_collector_receives_the_batch() {
    let pki = pki();
    let c = collector(&pki, vec![ok()]);
    let policy = Arc::new(LoopbackOnly::default());
    let t = test_env(policy.clone(), Arc::new(Stub(vec![])), &pki.ca);
    let e = exporter(&format!("https://127.0.0.1:{}", c.port), 3);
    assert_eq!(export_snapshot(&e, &t.env, &snapshot(1)), Round::Exported);
    c.thread.join().unwrap();
    let seen = c.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    assert!(
        seen[0].head.starts_with("POST /v1/metrics HTTP/1.1\r\n"),
        "{}",
        seen[0].head
    );
    assert!(
        seen[0]
            .head
            .contains("Content-Type: application/x-protobuf")
    );
    let r = ExportMetricsServiceRequest::decode(seen[0].body.as_slice()).unwrap();
    let names: Vec<&str> = r.resource_metrics[0].scope_metrics[0]
        .metrics
        .iter()
        .map(|m| m.name.as_str())
        .collect();
    assert_eq!(
        names,
        ["nvstx_core_cpu_seconds_total", "nvstx_core_memory_bytes"]
    );
    let s = status(&e);
    assert_eq!((s.exported_batches, s.failed_batches), (1, 0));
    assert_eq!(
        s.last_success_unix_ms,
        t.clock.load(Ordering::SeqCst) / 1_000_000
    );
    assert_eq!(policy.permits.load(Ordering::SeqCst), 1);
    assert!(t.waits.lock().unwrap().is_empty());
}

/// CT-NET-19 unit, DENY: a sink name that resolves to loopback or to the metadata address is refused under the
/// production policy (`NET_EGRESS_DENIED`): no address is admitted, nothing connects to the listener on the asked
/// port, and the batch is counted failed, never retried.
#[test]
fn ct_net_19_deny_a_name_resolving_to_loopback_or_metadata_is_never_dialled() {
    let pki = pki();
    let (l, port) = counting_listener();
    for ip in ["127.0.0.1", "169.254.169.254", "::ffff:127.0.0.1"] {
        let policy = Arc::new(CountedProduction::default());
        let t = test_env(
            policy.clone(),
            Arc::new(Stub(vec![ip.parse().unwrap()])),
            &pki.ca,
        );
        let e = exporter(&format!("https://collector.test:{port}"), 1);
        assert_eq!(export_snapshot(&e, &t.env, &snapshot(1)), Round::Exported);
        let s = status(&e);
        assert_eq!((s.exported_batches, s.failed_batches), (0, 1), "{ip}");
        assert_eq!(
            policy.permits.load(Ordering::SeqCst),
            0,
            "{ip}: nothing admitted"
        );
        assert!(
            t.waits.lock().unwrap().is_empty(),
            "{ip}: a refusal is not retried"
        );
    }
    assert_eq!(accepts(&l), 0, "zero connects");
}

/// CT-NET-19 unit, DENY: a redirect is never followed (`NET_EGRESS_REDIRECT_DENIED`): the redirect target, another
/// listener, gets zero connects, the batch is counted failed, and only the granted collector was dialled, once.
#[test]
fn ct_net_19_deny_a_redirect_is_not_followed() {
    let pki = pki();
    let (other, other_port) = counting_listener();
    let redirect = answer(
        "307 Temporary Redirect",
        &format!("Location: https://127.0.0.1:{other_port}/v1/metrics\r\n"),
        None,
        b"",
    );
    let c = collector(&pki, vec![redirect]);
    let policy = Arc::new(LoopbackOnly::default());
    let t = test_env(policy.clone(), Arc::new(Stub(vec![])), &pki.ca);
    let e = exporter(&format!("https://127.0.0.1:{}", c.port), 1);
    export_snapshot(&e, &t.env, &snapshot(1));
    c.thread.join().unwrap();
    let s = status(&e);
    assert_eq!((s.exported_batches, s.failed_batches), (0, 1));
    assert_eq!(
        policy.permits.load(Ordering::SeqCst),
        1,
        "only the granted collector"
    );
    assert_eq!(accepts(&other), 0, "the redirect target is never dialled");
    assert!(t.waits.lock().unwrap().is_empty());
}

/// Profile v1 §3 (S2b-1 review MED-1; S4.22 S3): 502 and 504 are retried and the third attempt is exported. Each
/// retryable answer keeps the batch queued and puts the sink in `backing_off` until its next retry (`Retry-After`
/// honoured, then the jittered exponential delay within [1 s, 2 s]); nothing is attempted before it is due, and
/// nothing sleeps. A 400 is rejected at once, never retried.
#[test]
fn retries_502_and_504_then_exports() {
    let pki = pki();
    let script = vec![
        answer("502 Bad Gateway", "Retry-After: 3\r\n", None, b""),
        answer("504 Gateway Timeout", "", None, b""),
        ok(),
    ];
    let c = collector(&pki, script);
    let t = test_env(
        Arc::new(LoopbackOnly::default()),
        Arc::new(Stub(vec![])),
        &pki.ca,
    );
    let wall_ms = || t.clock.load(Ordering::SeqCst) / 1_000_000;
    let e = exporter(&format!("https://127.0.0.1:{}", c.port), 1);
    assert_eq!(export_snapshot(&e, &t.env, &snapshot(1)), Round::Exported);
    let s = status(&e);
    assert_eq!(s.state, STATE_BACKING_OFF);
    assert_eq!(
        s.next_retry_unix_ms,
        wall_ms() + 3000,
        "Retry-After honoured"
    );
    assert!(s.backlog_bytes > 0, "the batch stays queued");
    assert_eq!((s.retried_batches, s.reconnects), (1, 0));
    // not due yet: no attempt
    t.advance(Duration::from_millis(2999));
    drain(&e, &t.env);
    assert_eq!(c.seen.lock().unwrap().len(), 1, "nothing before the retry");
    t.advance(Duration::from_millis(1));
    drain(&e, &t.env);
    let s = status(&e);
    assert_eq!(s.state, STATE_BACKING_OFF);
    // the second wait is the jittered exponential delay: within [1 s, 2 s]
    let wait = s.next_retry_unix_ms - wall_ms();
    assert!((1000..=2000).contains(&wait), "{wait}");
    t.advance(Duration::from_millis(wait));
    drain(&e, &t.env);
    c.thread.join().unwrap();
    assert_eq!(c.seen.lock().unwrap().len(), 3, "three attempts");
    let s = status(&e);
    assert_eq!((s.exported_batches, s.failed_batches), (1, 0));
    assert_eq!(
        (
            s.state.as_str(),
            s.backlog_bytes,
            s.next_retry_unix_ms,
            s.retried_batches,
            s.reconnects
        ),
        (STATE_OK, 0, 0, 2, 2)
    );
    assert!(t.waits.lock().unwrap().is_empty(), "nothing sleeps");
    // a 400 is rejected without a retry
    let c = collector(&pki, vec![answer("400 Bad Request", "", None, b"")]);
    let t = test_env(
        Arc::new(LoopbackOnly::default()),
        Arc::new(Stub(vec![])),
        &pki.ca,
    );
    let e = exporter(&format!("https://127.0.0.1:{}", c.port), 1);
    export_snapshot(&e, &t.env, &snapshot(1));
    c.thread.join().unwrap();
    assert_eq!(status(&e).failed_batches, 1);
    assert!(t.waits.lock().unwrap().is_empty());
}

/// S4.22 S3, fake clock: every wait of a sink's retry schedule is within [1 s, 5 min], whatever `Retry-After` says
/// (0 is raised to 1 s, an hour is cut to 5 min); the delay doubles to its ceiling; an attempt is due exactly at the
/// next retry and not a millisecond before; a success resets the schedule to 1 s.
#[test]
fn backoff_stays_within_1s_and_5min_on_a_fake_clock() {
    let b = Backoff::PROFILE_V1;
    let (floor, cap) = (Duration::from_secs(1), Duration::from_secs(300));
    let mut r = RetrySchedule::new(&b);
    assert!(r.due(Duration::ZERO) && !r.backing_off());
    let mut now = Duration::from_secs(5);
    let mut waits = Vec::new();
    for k in 0..40u64 {
        let after = match k % 5 {
            0 => Some(Duration::ZERO),
            1 => Some(Duration::from_secs(3600)),
            _ => None,
        };
        let w = r.fail(&b, now, k.wrapping_mul(0x9e37_79b9_7f4a_7c15), after);
        assert!(w >= floor && w <= cap, "wait {k}: {w:?}");
        assert!(r.backing_off());
        assert!(!r.due(now + w - Duration::from_millis(1)), "{k}");
        assert!(r.due(now + w), "{k}");
        waits.push(w);
        now += w;
    }
    assert_eq!(waits[0], floor, "Retry-After 0 is raised to 1 s");
    assert_eq!(waits[1], cap, "Retry-After 1 h is cut to 5 min");
    // the jittered delay has reached its ceiling: at least half of 5 min
    assert!(waits[38] >= cap / 2, "{waits:?}");
    r.reset(&b);
    assert!(!r.backing_off() && r.due(now));
    assert_eq!(r.fail(&b, now, 7, None), floor, "reset to the first wait");
}

/// The `show` half of S4.22 S3: with the collector down, every round's batch is queued and the sink's reported status
/// (the `metrics_snapshot` request the agent turns into `GET /v1/system/observability/config`) is `backing_off` with
/// the backlog and a next retry after now; once the collector is back on its port and the retry is due, the backlog
/// goes oldest first, the status is `ok` with no backlog and no next retry, and the next round exports at once.
#[test]
fn show_reports_backing_off_while_the_collector_is_down_and_ok_after_it_recovers() {
    let pki = pki();
    let port = down_port();
    let t = test_env(
        Arc::new(LoopbackOnly::default()),
        Arc::new(Stub(vec![])),
        &pki.ca,
    );
    let e = exporter(&format!("https://127.0.0.1:{port}"), 1);
    for _ in 0..3 {
        assert_eq!(export_snapshot(&e, &t.env, &snapshot(1)), Round::Exported);
        t.advance(INTERVAL);
    }
    let shown = lock(&e).status_request();
    assert_eq!(shown.generation, 1);
    let s = &shown.sinks[0];
    assert_eq!(s.state, STATE_BACKING_OFF, "DOWN: backing_off");
    assert_eq!(s.backlog_bytes, lock(&e).spool.bytes());
    assert_eq!(
        lock(&e).spool.len_of("otel"),
        3,
        "every round's batch is queued"
    );
    assert!(s.next_retry_unix_ms > 0);
    assert_eq!(
        (s.exported_batches, s.failed_batches, s.dropped_batches),
        (0, 0, 0)
    );
    assert_eq!((s.retried_batches, s.reconnects), (3, 2));

    // the collector comes back on the same port
    let l = TcpListener::bind(("127.0.0.1", port)).unwrap();
    let c = collector_on(&pki, l, vec![ok(), ok(), ok(), ok()]);
    t.advance(Backoff::PROFILE_V1.cap);
    drain(&e, &t.env);
    let shown = lock(&e).status_request();
    let s = &shown.sinks[0];
    assert_eq!(s.state, STATE_OK, "RECOVERED: ok");
    assert_eq!(
        (s.backlog_bytes, s.next_retry_unix_ms, s.exported_batches),
        (0, 0, 3)
    );
    assert_eq!(s.reconnects, 3, "the first dial after the outage");
    assert_eq!(export_snapshot(&e, &t.env, &snapshot(1)), Round::Exported);
    assert_eq!(
        status(&e).exported_batches,
        4,
        "the next round goes at once"
    );
    c.thread.join().unwrap();
    let times: Vec<u64> = c
        .seen
        .lock()
        .unwrap()
        .iter()
        .map(|r| cpu_times(&r.body).1)
        .collect();
    assert!(
        times.windows(2).all(|w| w[0] < w[1]),
        "oldest first: {times:?}"
    );
    assert!(t.waits.lock().unwrap().is_empty(), "nothing sleeps");
}

/// A `metrics_snapshot` host double: records every request (the status the agent shows on `GET`) and answers with a
/// snapshot.
#[derive(Default)]
struct StatusHost(Mutex<Vec<SnapshotRequest>>);

impl SnapshotHost for StatusHost {
    fn metrics_snapshot(&self, req: &SnapshotRequest) -> Result<Vec<u8>, Round> {
        self.0.lock().unwrap().push(req.clone());
        Ok(snapshot(1))
    }
}

impl StatusHost {
    /// The sink status the host heard last.
    fn shown(&self) -> SinkStatus {
        self.0.lock().unwrap().last().unwrap().sinks[0].clone()
    }

    fn requests(&self) -> usize {
        self.0.lock().unwrap().len()
    }
}

/// S422 ex14de (card row 43r7): a retry, made by a round's own drain or by a drain between rounds, sets a new next
/// retry, and the host hears it at once, before the next round, so `GET` never shows a next retry already past while
/// the provider has set the next one. The status report exports nothing: the batch cadence is unchanged. PRESERVE: a
/// tick that changes no sink's state or next retry sends nothing to the host.
#[test]
fn a_drain_retry_reports_its_new_next_retry_to_the_host_before_the_next_round() {
    let pki = pki();
    let port = down_port();
    let t = test_env(
        Arc::new(LoopbackOnly::default()),
        Arc::new(Stub(vec![])),
        &pki.ca,
    );
    let now_ms = || t.clock.load(Ordering::SeqCst) / 1_000_000;
    let e = exporter(&format!("https://127.0.0.1:{port}"), 1);
    let host = StatusHost::default();

    // a round: its request carries the status before the export; the batch then fails retryably in its drain
    assert_eq!(tick(&e, &host, &t.env, true), Some(Round::Exported));
    let first = status(&e);
    assert_eq!(first.state, STATE_BACKING_OFF);
    assert!(first.next_retry_unix_ms > now_ms());
    assert_eq!(
        host.shown(),
        first,
        "the round's own retry reaches the host before the next round"
    );

    // the retry falls due between rounds and fails again: a new next retry
    t.advance(Duration::from_millis(
        first.next_retry_unix_ms - now_ms() + 1,
    ));
    assert_eq!(tick(&e, &host, &t.env, false), None);
    let second = status(&e);
    assert_eq!(second.retried_batches, 2, "the drain retried");
    assert!(second.next_retry_unix_ms > now_ms());
    assert_eq!(
        host.shown(),
        second,
        "the drain's new next retry reaches the host before the next round"
    );

    // PRESERVE: a tick whose retry is not due changes nothing and sends nothing
    let sent = host.requests();
    assert_eq!(tick(&e, &host, &t.env, false), None);
    assert_eq!(host.requests(), sent, "no change, no report");
    // a status report's answer is never exported: only the round's batch is queued
    assert_eq!(lock(&e).spool.len_of("otel"), 1);
}

/// S4.22 S3: with a spool that holds two batches and the collector down, every batch queued is accounted for after
/// every round: queued = acknowledged + given up + dropped + still queued (`sent = acked + dropped + queued`, the
/// given-up batches counted with the dropped ones). The byte bound holds throughout, and the drops are the oldest.
/// After recovery a rejected batch (400) and an accepted one leave the spool and the sum still holds.
#[test]
fn drop_counting_conserves_sent_acked_dropped_queued() {
    let pki = pki();
    let port = down_port();
    let t = test_env(
        Arc::new(LoopbackOnly::default()),
        Arc::new(Stub(vec![])),
        &pki.ca,
    );
    let e = exporter(&format!("https://127.0.0.1:{port}"), 1);
    let conserved = |e: &Mutex<Exporter>| {
        let st = lock(e);
        let s = &st.sinks[0];
        let queued = st.spool.len_of(&s.name) as u64;
        assert_eq!(
            s.enqueued,
            s.status.exported_batches + s.status.failed_batches + s.status.dropped_batches + queued,
            "{:?} queued {queued}",
            s.status
        );
        assert!(st.spool.bytes() <= st.spool.cap());
        (s.enqueued, queued)
    };
    // the first batch sets the size; the spool is then cut to two and a half batches
    export_snapshot(&e, &t.env, &snapshot(1));
    {
        let mut st = lock(&e);
        let first = st.spool.front("otel").unwrap();
        let len = st.spool.bytes();
        st.spool = Spool::new(len * 5 / 2);
        st.spool.push("otel", Plane::Metrics, first).unwrap();
    }
    conserved(&e);
    for _ in 0..9 {
        t.advance(Backoff::PROFILE_V1.cap);
        export_snapshot(&e, &t.env, &snapshot(1));
        conserved(&e);
    }
    assert_eq!(conserved(&e), (10, 2));
    let s = status(&e);
    assert_eq!(
        (s.dropped_batches, s.exported_batches, s.failed_batches),
        (8, 0, 0)
    );
    let oldest_kept = cpu_times(&lock(&e).spool.front("otel").unwrap()).1;
    // recovery: the oldest is rejected, the next accepted
    let l = TcpListener::bind(("127.0.0.1", port)).unwrap();
    let c = collector_on(
        &pki,
        l,
        vec![answer("400 Bad Request", "", None, b""), ok()],
    );
    t.advance(Backoff::PROFILE_V1.cap);
    drain(&e, &t.env);
    c.thread.join().unwrap();
    assert_eq!(conserved(&e), (10, 0));
    let s = status(&e);
    assert_eq!(
        (s.dropped_batches, s.exported_batches, s.failed_batches),
        (8, 1, 1)
    );
    assert_eq!(
        cpu_times(&c.seen.lock().unwrap()[0].body).1,
        oldest_kept,
        "the drops were the oldest; the oldest kept went first"
    );
}

/// S2b-1 review note: a `200` body is read as `partial_success` only under `application/x-protobuf`; another content
/// type rejects the batch (DENY), the profile's type with a rejected count is still exported (ALLOW).
#[test]
fn a_200_body_is_decoded_only_as_protobuf() {
    let pki = pki();
    let partial = otlp::proto::ExportMetricsServiceResponse {
        partial_success: Some(otlp::proto::ExportMetricsPartialSuccess {
            rejected_data_points: 1,
        }),
    }
    .encode_to_vec();
    let script = vec![
        answer(
            "200 OK",
            "",
            Some("application/json"),
            b"{\"partialSuccess\":{}}",
        ),
        answer("200 OK", "", Some(otlp::CONTENT_TYPE), &partial),
    ];
    let c = collector(&pki, script);
    let t = test_env(
        Arc::new(LoopbackOnly::default()),
        Arc::new(Stub(vec![])),
        &pki.ca,
    );
    let e = exporter(&format!("https://127.0.0.1:{}", c.port), 1);
    export_snapshot(&e, &t.env, &snapshot(1));
    export_snapshot(&e, &t.env, &snapshot(1));
    c.thread.join().unwrap();
    let s = status(&e);
    assert_eq!((s.exported_batches, s.failed_batches), (1, 1));
}

/// S2b-1 review LOW-3: both timestamps come from one clock read, and a wall clock stepped back below the producer
/// epoch re-anchors it, so the next batch is still exported with `start_time` = `time` = the new reading (never
/// `StartAfterTime`); a producer restart re-anchors too, and an unchanged producer keeps its epoch.
#[test]
fn a_wall_clock_step_back_re_anchors_and_still_exports() {
    let pki = pki();
    let c = collector(&pki, vec![ok(), ok(), ok(), ok()]);
    let t = test_env(
        Arc::new(LoopbackOnly::default()),
        Arc::new(Stub(vec![])),
        &pki.ca,
    );
    let e = exporter(&format!("https://127.0.0.1:{}", c.port), 1);
    let (t0, t1, back, t3) = (
        2_000_000_000_000_000_000,
        2_000_000_015_000_000_000,
        1_000_000_000_000_000_000,
        1_000_000_015_000_000_000,
    );
    t.clock.store(t0, Ordering::SeqCst);
    export_snapshot(&e, &t.env, &snapshot(1));
    t.clock.store(t1, Ordering::SeqCst);
    export_snapshot(&e, &t.env, &snapshot(1));
    t.clock.store(back, Ordering::SeqCst);
    export_snapshot(&e, &t.env, &snapshot(1));
    t.clock.store(t3, Ordering::SeqCst);
    export_snapshot(&e, &t.env, &snapshot(2));
    c.thread.join().unwrap();
    let seen = c.seen.lock().unwrap().clone();
    let times: Vec<(u64, u64)> = seen.iter().map(|r| cpu_times(&r.body)).collect();
    assert_eq!(
        times,
        [(t0, t0), (t0, t1), (back, back), (t3, t3)],
        "epoch kept, re-anchored on the step back, re-anchored on the producer restart"
    );
    assert_eq!(status(&e).exported_batches, 4);
}

/// The configuration rules (nv-stx8's Q13): a stale generation is refused and changes nothing, the same one again is a
/// no-op, a newer one replaces the sinks and resets their status; a body that fails `configure` is refused; only
/// `otlp` sinks with the metrics plane get a grant, identified by (generation, sink name).
#[test]
fn configuration_generations_and_grants() {
    let e = exporter("https://collector.example:4318/otel/", 5);
    let mut e = e.into_inner().unwrap();
    assert_eq!(e.sinks[0].path, "/otel/v1/metrics");
    assert_eq!(e.sinks[0].authority, "collector.example:4318");
    assert_eq!(e.sinks[0].grant.log_id(), "5/otel");
    assert_eq!(e.sinks[0].grant.owner, OWNER);
    assert_eq!(e.sinks[0].grant.purpose, EgressPurpose::E10);
    e.sinks[0].status.exported_batches = 9;
    assert_eq!(e.apply(4, b""), ApplyOutcome::Stale);
    assert_eq!(e.apply(5, b"\xff"), ApplyOutcome::Unchanged);
    assert_eq!((e.generation(), e.status()[0].exported_batches), (5, 9));
    // a refused newer generation revokes every sink of the previous one (fail closed, XO ruling on MED-3)
    assert_eq!(e.apply(6, b"\xff\xff"), ApplyOutcome::Refused);
    assert_eq!(e.generation(), 6);
    assert!(!e.has_sinks());
    let specs = [
        SinkSpec {
            name: "vendor",
            kind: "vendor_export",
            endpoint: "https://v.example",
            planes: &["metrics"],
            audit_ack: "none",
        },
        SinkSpec {
            name: "logs",
            kind: "otlp",
            endpoint: "https://l.example",
            planes: &["logs"],
            audit_ack: "none",
        },
        SinkSpec {
            name: "lit",
            kind: "otlp",
            endpoint: "https://[2001:db8::5]:4318",
            planes: &["metrics"],
            audit_ack: "none",
        },
    ];
    let set = SinkSet::configure(ScopeKind::System, &specs).unwrap();
    assert_eq!(
        e.apply(7, &channel::encode_config(&set)),
        ApplyOutcome::Applied { sinks: 1 }
    );
    assert_eq!(e.status()[0].name, "lit");
    assert_eq!(e.status()[0].exported_batches, 0);
    assert_eq!(e.sinks[0].path, "/v1/metrics");
    assert!(matches!(e.sinks[0].grant.destination, Destination::Addr(_)));
    // an empty set leaves no sink and so no grant: nothing is ever dialled
    let none = SinkSet::configure(ScopeKind::System, &[]).unwrap();
    assert_eq!(
        e.apply(8, &channel::encode_config(&none)),
        ApplyOutcome::Applied { sinks: 0 }
    );
    assert!(!e.has_sinks());
}

/// CT-NET-19 unit, DENY (S2b-2 review MED-3, XO ruling: fail closed): generation 4 has a sink; a newer generation 5
/// that CP-006 refuses (it does not decode, as under version skew) revokes it. A batch of generation 4 already in
/// flight is refused at its next dial (`egress_denied`, the `NET_EGRESS_DENIED` line) before any address is judged; a
/// round has nothing to send and no host request is made; neither a re-send of 5 nor an older generation revives the
/// grant. Zero permits, zero connections, no retry wait.
#[test]
fn ct_net_19_deny_a_refused_generation_revokes_the_old_grants() {
    let pki = pki();
    let (l, port) = counting_listener();
    let policy = Arc::new(LoopbackOnly::default());
    let t = test_env(policy.clone(), Arc::new(Stub(vec![])), &pki.ca);
    let endpoint = format!("https://127.0.0.1:{port}");
    let e = exporter(&endpoint, 4);
    let in_flight = lock(&e).jobs();
    assert_eq!(in_flight.len(), 1);
    assert_eq!(lock(&e).apply(5, b"\xff\xff"), ApplyOutcome::Refused);
    {
        let st = lock(&e);
        assert_eq!((st.generation(), st.has_sinks()), (5, false));
    }
    assert_eq!(
        attempt(&e, &in_flight[0], &t.env, b"batch"),
        Attempt::Failed("egress_denied")
    );
    assert_eq!(export_snapshot(&e, &t.env, &snapshot(1)), Round::Exported);
    assert_eq!(
        round(&e, &Requester::default(), &t.env),
        Round::Idle,
        "no sink, no host request"
    );
    assert_eq!(
        lock(&e).apply(5, &config_body(&endpoint)),
        ApplyOutcome::Unchanged
    );
    assert_eq!(
        lock(&e).apply(4, &config_body(&endpoint)),
        ApplyOutcome::Stale
    );
    assert!(!lock(&e).has_sinks());
    assert_eq!(policy.permits.load(Ordering::SeqCst), 0);
    assert_eq!(accepts(&l), 0, "no connection under a revoked grant");
    assert!(t.waits.lock().unwrap().is_empty());
}

/// CT-NET-19 unit, ALLOW (paired with the deny above): a valid newer generation still grants and exports. Its grant
/// is named `5/otel` and its collector receives the batch; the replaced generation's grant is never dialled under.
#[test]
fn ct_net_19_allow_a_valid_newer_generation_still_grants_and_exports() {
    let pki = pki();
    let c = collector(&pki, vec![ok()]);
    let (l, port) = counting_listener();
    let policy = Arc::new(LoopbackOnly::default());
    let t = test_env(policy.clone(), Arc::new(Stub(vec![])), &pki.ca);
    let e = exporter(&format!("https://127.0.0.1:{port}"), 4);
    let replaced = lock(&e).jobs();
    assert_eq!(
        lock(&e).apply(5, &config_body(&format!("https://127.0.0.1:{}", c.port))),
        ApplyOutcome::Applied { sinks: 1 }
    );
    assert_eq!(lock(&e).sinks[0].grant.log_id(), "5/otel");
    assert_eq!(export_snapshot(&e, &t.env, &snapshot(1)), Round::Exported);
    c.thread.join().unwrap();
    assert_eq!(
        c.seen.lock().unwrap().len(),
        1,
        "the collector got the batch"
    );
    assert_eq!(
        (status(&e).exported_batches, status(&e).failed_batches),
        (1, 0)
    );
    assert_eq!(
        attempt(&e, &replaced[0], &t.env, b"batch"),
        Attempt::Failed("egress_denied")
    );
    assert_eq!(
        accepts(&l),
        0,
        "the replaced grant's collector was never dialled"
    );
    assert_eq!(policy.permits.load(Ordering::SeqCst), 1);
}

/// With no sink there is no request; with no session the request is refused before anything is sent.
#[test]
fn a_round_asks_the_host_only_with_sinks() {
    let pki = pki();
    let t = test_env(
        Arc::new(LoopbackOnly::default()),
        Arc::new(Stub(vec![])),
        &pki.ca,
    );
    let empty = Mutex::new(Exporter::default());
    assert_eq!(round(&empty, &Requester::new(), &t.env), Round::Idle);
    let e = exporter("https://collector.example", 1);
    assert_eq!(
        round(&e, &Requester::new(), &t.env),
        Round::NoAnswer(RequestError::NoSession)
    );
}

/// The trust anchors: unset is none; a file of PEM certificates is read; a missing or empty file is exit 78.
#[test]
fn trust_anchors_come_from_a_pem_file() {
    let pki = pki();
    assert!(anchors_from_env(|_| None).unwrap().is_empty());
    let dir = std::env::temp_dir().join(format!("cp006-anchors-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let b64 = |der: &[u8]| {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut s = String::new();
        for c in der.chunks(3) {
            let n = (u32::from(c[0]) << 16)
                | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
                | u32::from(*c.get(2).unwrap_or(&0));
            for i in 0..4 {
                if i <= c.len() {
                    s.push(T[((n >> (18 - 6 * i)) & 63) as usize] as char);
                } else {
                    s.push('=');
                }
            }
        }
        s
    };
    let pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        b64(pki.ca.as_ref())
    );
    let good = dir.join("ca.pem");
    std::fs::write(&good, pem).unwrap();
    let path = good.to_str().unwrap().to_owned();
    let got = anchors_from_env(|k| (k == ENV_TRUST_ANCHORS).then(|| path.clone())).unwrap();
    assert_eq!(got, vec![pki.ca.clone()]);
    let empty = dir.join("empty.pem");
    std::fs::write(&empty, "").unwrap();
    let path = empty.to_str().unwrap().to_owned();
    let e = anchors_from_env(|k| (k == ENV_TRUST_ANCHORS).then(|| path.clone())).unwrap_err();
    assert_eq!((e.variable, e.exit_code()), (ENV_TRUST_ANCHORS, 78));
    let missing = dir.join("missing.pem").to_str().unwrap().to_owned();
    assert!(anchors_from_env(|k| (k == ENV_TRUST_ANCHORS).then(|| missing.clone())).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

// ---- S4.22 S4: R2 audit delivery (`crate::audit`) against the same in-process TLS doubles ----

mod r2_delivery {
    use super::*;
    use crate::audit::{AuditDelivery, AuditHost, Delivered, deliver_audit};
    use nv_stx_telemetry::audit::batch::ChainStart;
    use nv_stx_telemetry::export::r2::{
        AckOutcome, AuditAckRequest, AuditAckResponse, AuditBatchesRequest, AuditBatchesResponse,
        AuditPosition, seal_j1,
    };

    /// A stand-in digest for sealing test batches (the codec checks shape, not the hash; nothing here verifies it).
    fn fake_sha(b: &[u8]) -> [u8; 32] {
        let mut o = [0u8; 32];
        for (i, x) in b.iter().enumerate() {
            o[i % 32] ^= x.wrapping_add(u8::try_from(i % 251).unwrap());
        }
        o
    }

    /// `n` sealed J1 batches of one event each, chained from the genesis.
    fn batches(n: u64) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut at = ChainStart::GENESIS;
        for s in 1..=n {
            let sealed = seal_j1(
                at,
                &[(s * 2, vec![u8::try_from(s).unwrap(); 40])],
                [9; 16],
                1,
                1,
                fake_sha,
            )
            .unwrap();
            at = nv_stx_telemetry::export::r2::after(&sealed[0].0).unwrap();
            out.push(sealed[0].1.clone());
        }
        out
    }

    fn digest_of(bytes: &[u8]) -> Vec<u8> {
        decode_batch_bytes(bytes).1
    }

    fn decode_batch_bytes(bytes: &[u8]) -> (u64, Vec<u8>) {
        let b = nv_stx_telemetry::audit::batch::decode_batch(bytes).unwrap();
        (b.batch_seq, b.batch_digest)
    }

    /// A host double: serves `stored` after its cursor and moves the cursor on a `Durable` for the exact digest of
    /// the next batch (the host rule itself is the agent's, tested there); every ack is recorded.
    struct Host {
        stored: Vec<Vec<u8>>,
        cursor: Mutex<u64>,
        acks: Mutex<Vec<AuditAckRequest>>,
    }

    impl Host {
        fn new(stored: Vec<Vec<u8>>) -> Self {
            Self {
                stored,
                cursor: Mutex::new(0),
                acks: Mutex::new(Vec::new()),
            }
        }
    }

    impl AuditHost for Host {
        fn batches(&self, req: &AuditBatchesRequest) -> Result<AuditBatchesResponse, String> {
            let c = *self.cursor.lock().unwrap();
            Ok(AuditBatchesResponse {
                cursor: Some(AuditPosition {
                    batch_seq: c,
                    batch_digest: Vec::new(),
                }),
                batches: self
                    .stored
                    .iter()
                    .skip(usize::try_from(c).unwrap())
                    .take(usize::try_from(req.max_count).unwrap())
                    .cloned()
                    .collect(),
            })
        }

        fn ack(&self, req: &AuditAckRequest) -> Result<AuditAckResponse, String> {
            self.acks.lock().unwrap().push(req.clone());
            let mut c = self.cursor.lock().unwrap();
            let next = self.stored.get(usize::try_from(*c).unwrap());
            let advanced = req.outcome == AckOutcome::Durable as i32
                && req.batch_seq == *c + 1
                && next.is_some_and(|b| digest_of(b) == req.batch_digest);
            if advanced {
                *c += 1;
            }
            Ok(AuditAckResponse {
                advanced,
                cursor: Some(AuditPosition {
                    batch_seq: *c,
                    batch_digest: Vec::new(),
                }),
                hold: if advanced {
                    String::new()
                } else {
                    "held".into()
                },
            })
        }
    }

    /// The `CONFIG_APPLY` body of an `otlp` metrics sink and a `siem` R2 sink at `r2_endpoint`.
    fn r2_config(r2_endpoint: &str) -> Vec<u8> {
        let specs = [
            SinkSpec {
                name: "otel",
                kind: "otlp",
                endpoint: "https://127.0.0.1:9/m",
                planes: &["metrics"],
                audit_ack: "none",
            },
            SinkSpec {
                name: "siem",
                kind: "siem",
                endpoint: r2_endpoint,
                planes: &["audit"],
                audit_ack: "durable",
            },
        ];
        channel::encode_config(&SinkSet::configure(ScopeKind::System, &specs).unwrap())
    }

    fn delivery(port: u16) -> Mutex<AuditDelivery> {
        let mut d = AuditDelivery::default();
        assert_eq!(
            d.apply(4, &r2_config(&format!("https://127.0.0.1:{port}/r2"))),
            1
        );
        Mutex::new(d)
    }

    fn receipt(digest: &[u8], receipt: &str) -> Vec<u8> {
        let hex: String = digest.iter().map(|x| format!("{x:02x}")).collect();
        let body = format!(
            r#"{{"batch_digest":"{hex}","receipt":"{receipt}","retained_until":"2027-11-15T00:00:00Z"}}"#
        );
        answer("200 OK", "", Some("application/json"), body.as_bytes())
    }

    /// ALLOW: a `200` echoing the exact digest with a receipt is `Durable`: the sink got the stored bytes exactly
    /// (`POST` to the endpoint's own path), the host got a `Durable` ack with the receipt, and the next batch followed.
    /// The metrics exporter's spool is untouched (audit never enters it).
    #[test]
    fn deliver_audit_durable_advances_and_sends_the_exact_bytes() {
        let pki = pki();
        let stored = batches(2);
        let c = collector(
            &pki,
            vec![
                receipt(&digest_of(&stored[0]), "r-1"),
                receipt(&digest_of(&stored[1]), "r-2"),
            ],
        );
        let t = test_env(
            Arc::new(LoopbackOnly::default()),
            Arc::new(Stub(vec![])),
            &pki.ca,
        );
        let d = delivery(c.port);
        let mut metrics = Exporter::default();
        metrics.apply(4, &r2_config(&format!("https://127.0.0.1:{}/r2", c.port)));
        let host = Host::new(stored.clone());
        let rounds = deliver_audit(&d, &host, &t.env);
        c.thread.join().unwrap();
        assert_eq!(rounds.len(), 1);
        assert_eq!((rounds[0].advanced, rounds[0].stopped.clone()), (2, None));
        let seen = c.seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 2);
        assert!(
            seen[0].head.starts_with("POST /r2 HTTP/1.1\r\n"),
            "{}",
            seen[0].head
        );
        assert_eq!(seen[0].body, stored[0], "the stored bytes, byte for byte");
        assert_eq!(seen[1].body, stored[1]);
        let acks = host.acks.lock().unwrap().clone();
        assert_eq!(acks.len(), 2);
        assert_eq!(acks[0].outcome, AckOutcome::Durable as i32);
        assert_eq!(acks[0].batch_digest, digest_of(&stored[0]));
        assert_eq!(acks[0].receipt, b"r-1");
        assert_eq!(acks[0].retained_until, "2027-11-15T00:00:00Z");
        assert_eq!(*host.cursor.lock().unwrap(), 2);
        // SEAM-18 INV-TEL-06: the metrics spool holds nothing of audit
        assert!(metrics.status().iter().all(|s| s.backlog_bytes == 0));
        assert_eq!(
            metrics.status().len(),
            1,
            "the R2 sink is not a metrics sink"
        );
    }

    /// One outcome that is not `Durable`: the host is told, its cursor stays, the next batch is not sent and the sink
    /// backs off.
    fn held(script: impl Fn(&[u8]) -> Vec<u8>, want: &Delivered, ack: Option<AckOutcome>) {
        let pki = pki();
        let stored = batches(2);
        let c = collector(&pki, vec![script(&digest_of(&stored[0]))]);
        let t = test_env(
            Arc::new(LoopbackOnly::default()),
            Arc::new(Stub(vec![])),
            &pki.ca,
        );
        let d = delivery(c.port);
        let host = Host::new(stored);
        let rounds = deliver_audit(&d, &host, &t.env);
        c.thread.join().unwrap();
        assert_eq!(rounds[0].advanced, 0);
        assert_eq!(rounds[0].stopped.as_ref(), Some(want));
        assert_eq!(
            c.seen.lock().unwrap().len(),
            1,
            "the next batch is not sent"
        );
        let acks = host.acks.lock().unwrap().clone();
        assert_eq!(
            acks.iter().map(|a| a.outcome).collect::<Vec<_>>(),
            ack.map(|a| a as i32).into_iter().collect::<Vec<_>>()
        );
        assert_eq!(*host.cursor.lock().unwrap(), 0);
        // backing off: the next round is not due yet, so nothing is asked or sent
        let again = deliver_audit(&d, &host, &t.env);
        assert!(again.is_empty(), "{again:?}");
    }

    /// DENY: a `202` is `Received`, reported, never durable.
    #[test]
    fn deliver_audit_received_never_advances() {
        held(
            |_| answer("202 Accepted", "", None, b""),
            &Delivered::Received,
            Some(AckOutcome::Received),
        );
    }

    /// DENY: a `400` is `Rejected`, reported.
    #[test]
    fn deliver_audit_rejected_never_advances() {
        held(
            |_| answer("400 Bad Request", "", None, b""),
            &Delivered::Rejected,
            Some(AckOutcome::Rejected),
        );
    }

    /// DENY: a `200` echoing another digest is not `Durable` (ruling Q6: any other 2xx is `Received`).
    #[test]
    fn deliver_audit_wrong_digest_is_received_not_durable() {
        held(
            |_| receipt(&[0x5A; 32], "r-x"),
            &Delivered::Received,
            Some(AckOutcome::Received),
        );
    }

    /// DENY: a `503` is retried after the backoff and never acknowledged at all.
    #[test]
    fn deliver_audit_unavailable_is_retried_without_an_ack() {
        held(
            |_| answer("503 Service Unavailable", "Retry-After: 2\r\n", None, b""),
            &Delivered::Retry(Some(Duration::from_secs(2))),
            None,
        );
    }

    /// The Q6 receipt rules: a receipt over 512 bytes, a malformed body, a missing member or an uppercase digest is
    /// never `Durable`.
    #[test]
    fn a_receipt_is_durable_only_in_its_exact_form() {
        let d = [0xAB; 32];
        let hex: String = d.iter().map(|x| format!("{x:02x}")).collect();
        let resp = |body: String| http::Response {
            status: 200,
            content_type: Some("application/json".into()),
            retry_after_s: None,
            body: body.into_bytes(),
        };
        let good = format!(
            r#" {{ "batch_digest" : "{hex}", "receipt":"r1", "retained_until":"2027-11-15T00:00:00Z" }} "#
        );
        assert_eq!(
            crate::audit::classify(&resp(good), &d),
            Delivered::Durable {
                receipt: b"r1".to_vec(),
                retained_until: "2027-11-15T00:00:00Z".into()
            }
        );
        for bad in [
            format!(
                r#"{{"batch_digest":"{hex}","receipt":"{}","retained_until":"2027-11-15T00:00:00Z"}}"#,
                "x".repeat(513)
            ),
            format!(
                r#"{{"batch_digest":"{hex}","receipt":"r","retained_until":"2027-11-15T00:00:00Z""#
            ),
            format!(r#"{{"batch_digest":"{hex}","receipt":"r"}}"#),
            format!(
                r#"{{"batch_digest":"{}","receipt":"r","retained_until":"2027-11-15T00:00:00Z"}}"#,
                hex.to_uppercase()
            ),
            format!(
                r#"{{"batch_digest":"{hex}","receipt":"r","retained_until":"2027-11-15T00:00:00Z","receipt":"s"}}"#
            ),
            format!(
                r#"{{"batch_digest":"{hex}","receipt":1,"retained_until":"2027-11-15T00:00:00Z"}}"#
            ),
        ] {
            assert_eq!(
                crate::audit::classify(&resp(bad.clone()), &d),
                Delivered::Received,
                "{bad}"
            );
        }
    }

    /// Configuration: only a `siem` sink with an `AuditSinkGrant` is delivered to; a stale generation changes nothing;
    /// a refused newer body drops every R2 sink (fail closed).
    #[test]
    fn r2_sinks_come_only_from_audit_grants() {
        let mut d = AuditDelivery::default();
        assert_eq!(
            d.apply(1, &config_body("https://127.0.0.1:9")),
            0,
            "an otlp sink is no R2 sink"
        );
        let worm = channel::encode_config(
            &SinkSet::configure(
                ScopeKind::System,
                &[SinkSpec {
                    name: "worm",
                    kind: "worm_s3",
                    endpoint: "https://127.0.0.1:9/w",
                    planes: &["audit"],
                    audit_ack: "durable",
                }],
            )
            .unwrap(),
        );
        assert_eq!(d.apply(2, &worm), 0, "worm_s3 is not delivered to in DEV-3");
        assert_eq!(d.apply(3, &r2_config("https://127.0.0.1:9/r2")), 1);
        assert_eq!(d.sink_names(), ["siem"]);
        assert_eq!(d.apply(2, &config_body("https://127.0.0.1:9")), 1, "stale");
        assert_eq!(
            d.apply(5, &[0xff, 0xff]),
            0,
            "a refused newer body drops every sink"
        );
    }
}
