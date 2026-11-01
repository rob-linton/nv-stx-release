//! WP-M0-14 task 4a, P-43/P-44: per-session cost and the concurrent session ceiling of the 30 Hz WebTransport
//! publisher (P-43) and the 1 Hz SSE relay (P-44), on loopback (design note `:58`, `:224`, `:225`). Test tooling on
//! the pinned stack (SEAM-18 OD-TEL-06 option (B)); never a product runtime.
//!
//! One binary, two roles, so the clients' CPU never counts as the server's:
//! - **driver** `session_ceiling_probe --kind wt|sse [--max-sessions N] [--steps 1,2,4,…] [--hold-seconds H]`
//!   starts the server role as its child, writes the run's ticket on the child's stdin (never on argv), then opens
//!   sessions in steps. At each step it holds H seconds and samples the server's CPU ticks, RSS and threads, its own
//!   CPU, and the system runtime (`/proc/schedstat`), and checks that every session is still delivered to.
//! - **server** `session_ceiling_probe --serve wt|sse --max-sessions N --seconds S` (started only by the driver, as
//!   the literal `./session_ceiling_probe`) binds 127.0.0.1 only (SEAM-12 INV-NET-01), TLS 1.3, no 0-RTT
//!   (INV-NET-06), and prints `ready <port> <cert-der-hex>`:
//!   - `wt`: one `current_thread` runtime (the publisher is one core at most, SEAM-18 §8). A session takes a slot at
//!     establishment; with every slot taken it is closed `0x0108` before any stream read or datagram (SEAM-18
//!     §3.22). It must present the ticket in a `hello` on the first bidirectional stream within 5 s, else `0x0101`.
//!     A 30 Hz absolute-deadline ticker encodes one 1,100-byte NVTF frame and sends it to every admitted session.
//!   - `sse`: a thread per connection. Over the ceiling the reply is a bounded `503` with `Retry-After: 1` and the
//!     connection is closed; a wrong ticket gets `401`; otherwise `200 text/event-stream` with one event of about
//!     2 KiB per second on an absolute schedule.
//!   - stdin lines `cap <n>` lower the ceiling; end of stdin stops the server, which prints a summary JSON and
//!     exits 0.
//!
//! Stepping stops at the ceiling N, or earlier on:
//! - `resource`: the server above 1 core or 256 MiB RSS (SEAM-18 §8 [PROPOSED] publisher figures; for SSE a
//!   stand-in bound, because no relay ceiling is stated);
//! - `delivery-degraded`: a session below half the 30 Hz rate, or an SSE gap above 1.5 s;
//! - `client-bound`: delivery degraded while the driver itself used ≥ 0.9 core; that count and above are NO DATA
//!   for the server, never a server result.
//!
//! On an early stop the driver lowers the server's cap to the current count. Then the refusal pair runs: session
//! c+1 must be refused (`0x0108` and no datagram, or `503` with `Retry-After`) AND every existing session keeps
//! receiving for 3 s. A wrong-ticket session is also refused (`0x0101` / `401`) before stepping begins.
//!
//! Outcomes (P-43 `wt` / P-44 `sse`):
//! - `nv-stx-p43-done` / `nv-stx-p44-done` (exit 0), after the JSON line and `nv-stx-p43-ceiling-ok` /
//!   `nv-stx-p44-ceiling-ok` when the refusal pair held;
//! - exit 1, `nv-stx-p43-fail:<what>` / `nv-stx-p44-fail:<what>`: the refusal pair failed, the ticket gate let a
//!   wrong ticket in, the server failed or exited non-zero;
//! - exit 2, `nv-stx-p43-unhealthy:<why>` / `nv-stx-p44-unhealthy:<why>`: `/proc` unreadable, the server never
//!   became ready, step 1 could not be established, or the client was the bottleneck at the refusal test (NO DATA).

#![forbid(unsafe_code)]
#![allow(clippy::print_stdout)] // a command-line probe reports its result lines on stdout (SEAM-01 §3.11)

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use nv_stx_telemetry::live::frames::{
    ClockState, Coverage, Entry, EntryKind, NvtfFrame, ProducerBlock, Unit, nvtf_flags,
};
use nv_stx_telemetry::live::traffic::{
    ByteBasis, CounterKey, KeyLevel, TrafficClass, TransferPurpose,
};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use web_transport_quinn::proto::ConnectRequest;

type Error = Box<dyn std::error::Error + Send + Sync>;

/// The only program the driver starts: itself, in the server role.
const SELF: &str = "./session_ceiling_probe";
const ALPN_H3: &[u8] = b"h3";
const PERIOD_NS: u64 = 33_333_333; // [ARCH] 30 Hz period (SEAM-18 §3.17)
const RATE_HZ: f64 = 30.0;
const NVTF_LIMIT: usize = 1_100; // [PROPOSED] SEAM-18 §3.22 datagram payload
const HELLO_WAIT: Duration = Duration::from_secs(5); // [PROPOSED] SEAM-18 §3.22: no valid hello in 5 s -> 0x0101
const MAX_HELLO: usize = 4_096;
// close codes of SEAM-18 §3.22 [PROPOSED]
const CLOSE_TICKET_INVALID: u32 = 0x0101;
const CLOSE_CEILING: u32 = 0x0108;
const SESSIONS_MAX: u64 = 1_024;
// [PROPOSED] SEAM-18 §8: CP-020 publisher ≤ 1 core-equivalent and ≤ 256 MiB RSS (the SSE stand-in bound too)
const CEIL_CORES: f64 = 1.0;
const CEIL_RSS_KIB: u64 = 256 * 1024;
const CLIENT_BOUND_CORES: f64 = 0.9;
const RATE_FLOOR: f64 = 0.5; // a session below half the 30 Hz rate is not being delivered to
const SSE_GAP_MAX: Duration = Duration::from_millis(1_500); // 1 s cadence plus scheduling slack
const SSE_EVENT_BYTES: usize = 2_048;
const SSE_PATH: &str = "/v1/telemetry/racks/stream";
const READY_WAIT: Duration = Duration::from_secs(15);
const ESTABLISH_WAIT: Duration = Duration::from_secs(15);
const REFUSAL_WATCH: Duration = Duration::from_secs(3);
const HEAD_CAP: usize = 8 * 1_024;
/// WebTransport client sessions per client UDP socket. With one socket for all sessions the fan-out burst (N × 1.1 KB
/// per tick) overflowed that socket's receive buffer: at 128 sessions the client socket's own drop counter
/// (`/proc/net/udp`) was 2,528 over 4 s, equal to the kernel's `RcvbufErrors` delta, with 0 on the server socket
/// (lane nv-stx3, 1 Nov 2026). Real subscribers are separate machines; 16 per socket keeps a tick's burst near 18 KB.
const SESSIONS_PER_ENDPOINT: usize = 16;
const IO_TIMEOUT: Duration = Duration::from_secs(5);

// ---------------------------------------------------------------------------------------------------------------
// Errors and markers
// ---------------------------------------------------------------------------------------------------------------

#[derive(Debug)]
struct Failed(String);
#[derive(Debug)]
struct Unhealthy(String);
impl std::fmt::Display for Failed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::fmt::Display for Unhealthy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Failed {}
impl std::error::Error for Unhealthy {}

fn failed(what: &str) -> Error {
    Box::new(Failed(what.to_owned()))
}
fn unhealthy(why: &str) -> Error {
    Box::new(Unhealthy(why.to_owned()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Wt,
    Sse,
}

impl Kind {
    fn parse(s: &str) -> Option<Self> {
        match s {
            "wt" => Some(Kind::Wt),
            "sse" => Some(Kind::Sse),
            _ => None,
        }
    }
    fn name(self) -> &'static str {
        match self {
            Kind::Wt => "wt",
            Kind::Sse => "sse",
        }
    }
    /// `(done, ceiling-ok, fail prefix, unhealthy prefix)`: P-43 is WebTransport, P-44 is SSE.
    fn markers(self) -> (&'static str, &'static str, &'static str, &'static str) {
        match self {
            Kind::Wt => (
                "nv-stx-p43-done",
                "nv-stx-p43-ceiling-ok",
                "nv-stx-p43-fail:",
                "nv-stx-p43-unhealthy:",
            ),
            Kind::Sse => (
                "nv-stx-p44-done",
                "nv-stx-p44-ceiling-ok",
                "nv-stx-p44-fail:",
                "nv-stx-p44-unhealthy:",
            ),
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i.saturating_add(2))?, 16).ok())
        .collect()
}

/// Equal length and equal bytes, without an early exit on the first difference.
fn ticket_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Wall-clock nanoseconds for the NVTF publish stamp only; nothing is decided from it (SEAM-06 not involved).
fn wall_ns() -> i64 {
    #[allow(clippy::disallowed_methods)]
    let d = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    i64::try_from(d.as_nanos()).unwrap_or(0)
}

// ---------------------------------------------------------------------------------------------------------------
// Arguments (pure, unit-tested)
// ---------------------------------------------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
enum Role {
    Driver {
        kind: Kind,
        max: u64,
        steps: Vec<u64>,
        hold: u64,
    },
    Serve {
        kind: Kind,
        max: u64,
        seconds: u64,
    },
}

/// Powers of two below `max`, then `max` itself.
fn default_steps(max: u64) -> Vec<u64> {
    let mut v = Vec::new();
    let mut k = 1u64;
    while k < max {
        v.push(k);
        k = k.saturating_mul(2);
    }
    v.push(max);
    v
}

/// A custom list: strictly increasing, each in `1..=max`.
fn parse_steps(s: &str, max: u64) -> Result<Vec<u64>, String> {
    let v: Vec<u64> = s
        .split(',')
        .map(|x| x.trim().parse().map_err(|_| format!("--steps: {x:?}")))
        .collect::<Result<_, _>>()?;
    if v.is_empty() || v.windows(2).any(|w| w.first() >= w.get(1)) {
        return Err("--steps must be strictly increasing".to_owned());
    }
    if v.iter().any(|k| *k == 0 || *k > max) {
        return Err("--steps must lie in 1..=--max-sessions".to_owned());
    }
    Ok(v)
}

fn parse_args(args: &[String]) -> Result<Role, String> {
    let known = [
        "--kind",
        "--serve",
        "--max-sessions",
        "--steps",
        "--hold-seconds",
        "--seconds",
    ];
    let mut map = std::collections::BTreeMap::new();
    let mut it = args.iter();
    while let Some(k) = it.next() {
        if !known.contains(&k.as_str()) {
            return Err(format!("unknown argument {k}"));
        }
        let v = it.next().ok_or_else(|| format!("{k} needs a value"))?;
        if map.insert(k.as_str(), v.as_str()).is_some() {
            return Err(format!("{k} given twice"));
        }
    }
    let num = |k: &str, default: u64, min: u64, max: u64| -> Result<u64, String> {
        let v = match map.get(k) {
            Some(s) => s.parse().map_err(|_| format!("{k}: not a number"))?,
            None => default,
        };
        if (min..=max).contains(&v) {
            Ok(v)
        } else {
            Err(format!("{k} must be {min}..={max}"))
        }
    };
    let max = num("--max-sessions", 256, 1, SESSIONS_MAX)?;
    match (map.get("--kind"), map.get("--serve")) {
        (Some(k), None) => {
            if map.contains_key("--seconds") {
                return Err("--seconds is a server argument".to_owned());
            }
            let kind = Kind::parse(k).ok_or("--kind is wt or sse")?;
            let steps = match map.get("--steps") {
                Some(s) => parse_steps(s, max)?,
                None => default_steps(max),
            };
            Ok(Role::Driver {
                kind,
                max,
                steps,
                hold: num("--hold-seconds", 4, 2, 10)?,
            })
        }
        (None, Some(k)) => {
            if map.contains_key("--steps") || map.contains_key("--hold-seconds") {
                return Err("--steps and --hold-seconds are driver arguments".to_owned());
            }
            Ok(Role::Serve {
                kind: Kind::parse(k).ok_or("--serve is wt or sse")?,
                max,
                seconds: num("--seconds", 60, 10, 600)?,
            })
        }
        _ => Err("give exactly one of --kind or --serve".to_owned()),
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Session slots (plan-check H1: reserved at establishment, so a burst can never exceed the cap)
// ---------------------------------------------------------------------------------------------------------------

#[derive(Debug)]
struct Slots {
    cap: u64,
    held: u64,
    peak: u64,
}

impl Slots {
    fn new(cap: u64) -> Self {
        Slots {
            cap,
            held: 0,
            peak: 0,
        }
    }
    fn try_reserve(&mut self) -> bool {
        if self.held >= self.cap {
            return false;
        }
        self.held = self.held.saturating_add(1);
        self.peak = self.peak.max(self.held);
        true
    }
    fn release(&mut self) {
        self.held = self.held.saturating_sub(1);
    }
    /// Lower (or raise) the ceiling; sessions already held keep their slots.
    fn set_cap(&mut self, cap: u64) {
        self.cap = cap;
    }
}

/// Releases a slot when dropped, on every exit path of a session or connection.
struct SlotGuard(Arc<Mutex<Slots>>);
impl Drop for SlotGuard {
    fn drop(&mut self) {
        lock(&self.0).release();
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Measurement helpers (pure parts unit-tested)
// ---------------------------------------------------------------------------------------------------------------

/// `utime + stime` of a `/proc/<pid>/stat` line (fields after the parenthesised comm).
fn stat_ticks(line: &str) -> Option<u64> {
    let (_, rest) = line.rsplit_once(')')?;
    let f: Vec<&str> = rest.split_whitespace().collect();
    let utime: u64 = f.get(11)?.parse().ok()?;
    let stime: u64 = f.get(12)?.parse().ok()?;
    Some(utime.saturating_add(stime))
}

/// A `Key:   N kB` (or plain `N`) field of a `/proc` status-style file.
fn kv_field(s: &str, key: &str) -> Option<u64> {
    s.lines()
        .find_map(|l| l.strip_prefix(key))
        .and_then(|v| v.split_whitespace().next())
        .and_then(|v| v.parse().ok())
}

/// Total task runtime in nanoseconds over every CPU from `/proc/schedstat` (versions 15-17), as in
/// `platform_cost_probe.rs`: the system figure that per-task times agree with.
fn parse_schedstat_ns(s: &str) -> Option<u64> {
    let version: u32 = s
        .lines()
        .next()?
        .strip_prefix("version ")?
        .trim()
        .parse()
        .ok()?;
    if !(15..=17).contains(&version) {
        return None;
    }
    let mut total = 0u64;
    let mut cpus = 0u32;
    for l in s.lines().filter(|l| {
        l.strip_prefix("cpu")
            .is_some_and(|r| r.starts_with(|c: char| c.is_ascii_digit()))
    }) {
        let v: u64 = l.split_whitespace().nth(7)?.parse().ok()?;
        total = total.saturating_add(v);
        cpus = cpus.saturating_add(1);
    }
    (cpus > 0).then_some(total)
}

#[derive(Clone, Copy, Debug, Default)]
struct ProcPoint {
    ticks: u64,
    rss_kib: u64,
    threads: u64,
}

fn proc_point(pid: &str) -> Option<ProcPoint> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    Some(ProcPoint {
        ticks: stat_ticks(&stat)?,
        rss_kib: kv_field(&status, "VmRSS:").unwrap_or(0),
        threads: kv_field(&status, "Threads:").unwrap_or(0),
    })
}

fn clk_tck() -> u64 {
    // USER_HZ is 100 on every Linux target nv-stx builds for (fsp01 measured 100); the window record confirms it
    100
}

fn cores(ticks: u64, secs: f64) -> f64 {
    if secs <= 0.0 {
        return 0.0;
    }
    #[allow(clippy::cast_precision_loss)] // tick counts are far below 2^52
    let t = ticks as f64;
    #[allow(clippy::cast_precision_loss)]
    let c = clk_tck() as f64;
    t / c / secs
}

/// Least-squares line `y = slope * x + intercept`; `None` with fewer than two distinct x values.
fn least_squares(points: &[(f64, f64)]) -> Option<(f64, f64)> {
    #[allow(clippy::cast_precision_loss)]
    let n = points.len() as f64;
    if points.len() < 2 {
        return None;
    }
    let (sx, sy) = points
        .iter()
        .fold((0.0, 0.0), |(a, b), (x, y)| (a + x, b + y));
    let (mx, my) = (sx / n, sy / n);
    let sxx: f64 = points.iter().map(|(x, _)| (x - mx) * (x - mx)).sum();
    if sxx <= f64::EPSILON {
        return None;
    }
    let sxy: f64 = points.iter().map(|(x, y)| (x - mx) * (y - my)).sum();
    let slope = sxy / sxx;
    Some((slope, my - slope * mx))
}

/// The largest gap between consecutive events inside `[start, end]`, counting the edges: a stream that stops
/// receiving shows the time since its last event.
fn max_gap(events: &[Duration], start: Duration, end: Duration) -> Duration {
    let mut prev = start;
    let mut worst = Duration::ZERO;
    for e in events.iter().filter(|e| **e >= start && **e <= end) {
        worst = worst.max(e.saturating_sub(prev));
        prev = *e;
    }
    worst.max(end.saturating_sub(prev))
}

/// Datagrams received per second over `secs`, against the 30 Hz floor.
fn rate_ok(received: u64, secs: f64) -> bool {
    if secs <= 0.0 {
        return false;
    }
    #[allow(clippy::cast_precision_loss)]
    let r = received as f64 / secs;
    r >= RATE_FLOOR * RATE_HZ
}

// ---------------------------------------------------------------------------------------------------------------
// NVTF frame (the browser_wt_probe fill: one producer block filled to the 1,100-byte limit)
// ---------------------------------------------------------------------------------------------------------------

fn nvtf(seq: u64) -> NvtfFrame {
    // 120-byte frame header, 64-byte block header, 32 bytes per entry (SEAM-18 §3.20 layouts)
    let entries = (NVTF_LIMIT.saturating_sub(120 + 64) / 32).min(255);
    let block = ProducerBlock {
        producer_id: [0x09; 16],
        boot_seq: 1,
        boot_nonce: 0x5eed,
        sample_seq: seq,
        interval_start_wall_ns: 0,
        interval_end_wall_ns: 0,
        interval_len_us: 33_333,
        clock_uncert_us: 0,
        coverage: Coverage::Complete,
        clock_state: ClockState::Unqualified,
        flags: 0,
        missed_ticks: 0,
        entries: (0..entries)
            .map(|e| Entry {
                key: CounterKey {
                    src_ix: u16::try_from(e).unwrap_or(0),
                    dst_ix: 1,
                    class: TrafficClass::UploadRelay,
                    purpose: TransferPurpose::Foreground,
                    transport: 0,
                    basis: ByteBasis::Payload,
                    level: KeyLevel::NodeEdge,
                },
                kind: EntryKind::CounterPair,
                unit: Unit::Bytes,
                aux: 0,
                v1: seq.saturating_mul(1_000),
                v2: seq.saturating_sub(1).saturating_mul(1_000),
            })
            .collect(),
    };
    NvtfFrame {
        flags: nvtf_flags::LAST_SUBSET,
        view_id: 1,
        publisher_id: [0x0b; 16],
        publisher_boot_seq: 1,
        publisher_boot_nonce: 0x5eed,
        frame_seq: seq,
        shard_id: [0x5a; 16],
        assignment_generation: 7,
        topology_revision: 3,
        dictionary_revision: 2,
        reporting_rack_ix: 0,
        subset_index: 0,
        subset_count: 1,
        publish_wall_ns: wall_ns(),
        publish_clock_uncert_us: 0,
        pub_rate_chz: 3_000,
        blocks: vec![block],
    }
}

// ---------------------------------------------------------------------------------------------------------------
// TLS material
// ---------------------------------------------------------------------------------------------------------------

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

fn tls_material() -> Result<(CertificateDer<'static>, PrivatePkcs8KeyDer<'static>), Error> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let cert = rcgen::CertificateParams::new(vec!["localhost".to_owned()])?.self_signed(&key)?;
    Ok((
        cert.der().clone(),
        PrivatePkcs8KeyDer::from(key.serialize_der()),
    ))
}

fn server_tls(
    cert: &CertificateDer<'static>,
    key: &PrivatePkcs8KeyDer<'static>,
    alpn: &[u8],
) -> Result<rustls::ServerConfig, Error> {
    let mut tls = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], PrivateKeyDer::Pkcs8(key.clone_key()))?;
    tls.alpn_protocols = vec![alpn.to_vec()];
    tls.max_early_data_size = 0; // SEAM-12 INV-NET-06: no 0-RTT on any listener, QUIC included
    Ok(tls)
}

fn client_tls(cert: &CertificateDer<'static>, alpn: &[u8]) -> Result<rustls::ClientConfig, Error> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.clone())?;
    let mut tls = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![alpn.to_vec()];
    Ok(tls)
}

fn random_ticket() -> Result<Vec<u8>, Error> {
    let mut b = vec![0u8; 32];
    rustls::crypto::aws_lc_rs::default_provider()
        .secure_random
        .fill(&mut b)
        .map_err(|_| unhealthy("rand"))?;
    Ok(b)
}

// ---------------------------------------------------------------------------------------------------------------
// Server role
// ---------------------------------------------------------------------------------------------------------------

struct ServerCounters {
    refused_ceiling: AtomicU64,
    refused_ticket: AtomicU64,
    frames: AtomicU64,
    sends: AtomicU64,
    send_errors: AtomicU64,
    quic_tx: AtomicU64,
}

impl ServerCounters {
    fn new() -> Self {
        ServerCounters {
            refused_ceiling: AtomicU64::new(0),
            refused_ticket: AtomicU64::new(0),
            frames: AtomicU64::new(0),
            sends: AtomicU64::new(0),
            send_errors: AtomicU64::new(0),
            quic_tx: AtomicU64::new(0),
        }
    }
    fn bump(c: &AtomicU64) {
        c.fetch_add(1, Ordering::Relaxed);
    }
    fn json(&self, kind: Kind, peak: u64) -> Value {
        let g = |c: &AtomicU64| c.load(Ordering::Relaxed);
        json!({"role": "server", "kind": kind.name(), "peak_sessions": peak,
               "refused_ceiling": g(&self.refused_ceiling), "refused_ticket": g(&self.refused_ticket),
               "frames": g(&self.frames), "sends": g(&self.sends), "send_errors": g(&self.send_errors),
               "quic_tx_datagrams": g(&self.quic_tx)})
    }
}

/// Reads `cap <n>` lines from stdin; end of stdin (the driver finished or died) stops the server.
fn stdin_control(
    mut lines: std::io::Lines<BufReader<std::io::Stdin>>,
    slots: Arc<Mutex<Slots>>,
    stop: Arc<AtomicBool>,
) {
    thread::Builder::new()
        .name("srv-stdin".to_owned())
        .spawn(move || {
            while let Some(Ok(l)) = lines.next() {
                if let Some(n) = l.strip_prefix("cap ").and_then(|n| n.trim().parse().ok()) {
                    lock(&slots).set_cap(n);
                }
            }
            stop.store(true, Ordering::Relaxed);
        })
        .ok();
}

fn serve(kind: Kind, max: u64, seconds: u64) -> Result<(), Error> {
    let mut lines = BufReader::new(std::io::stdin()).lines();
    // the ticket arrives on stdin, never on argv (S5 never-emit, SEAM-18 INV-TEL-07)
    let ticket = lines
        .next()
        .and_then(Result::ok)
        .and_then(|l| unhex(l.trim()))
        .ok_or_else(|| unhealthy("no-ticket"))?;
    let (cert, key) = tls_material()?;
    let slots = Arc::new(Mutex::new(Slots::new(max)));
    let stop = Arc::new(AtomicBool::new(false));
    let counters = Arc::new(ServerCounters::new());
    stdin_control(lines, Arc::clone(&slots), Arc::clone(&stop));
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(seconds))
        .unwrap_or_else(Instant::now);
    match kind {
        Kind::Wt => serve_wt(&cert, &key, ticket, &slots, &stop, &counters, deadline)?,
        Kind::Sse => serve_sse(&cert, &key, ticket, &slots, &stop, &counters, deadline)?,
    }
    let peak = lock(&slots).peak;
    println!("{}", counters.json(kind, peak));
    Ok(())
}

fn serve_wt(
    cert: &CertificateDer<'static>,
    key: &PrivatePkcs8KeyDer<'static>,
    ticket: Vec<u8>,
    slots: &Arc<Mutex<Slots>>,
    stop: &Arc<AtomicBool>,
    counters: &Arc<ServerCounters>,
    deadline: Instant,
) -> Result<(), Error> {
    // one thread: the publisher stand-in is at most one core, the SEAM-18 §8 ceiling
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async {
        let tls = server_tls(cert, key, ALPN_H3)?;
        let cfg = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
        // SEAM-12 INV-NET-01: loopback only, never a wildcard address
        let ep = quinn::Endpoint::server(cfg, "127.0.0.1:0".parse()?)?;
        println!("ready {} {}", ep.local_addr()?.port(), hex(cert.as_ref()));
        let active: Arc<Mutex<Vec<(u64, web_transport_quinn::Session)>>> =
            Arc::new(Mutex::new(Vec::new()));
        let ticket = Arc::new(ticket);
        let accept = {
            let (ep, active, slots, counters, ticket) = (
                ep.clone(),
                Arc::clone(&active),
                Arc::clone(slots),
                Arc::clone(counters),
                Arc::clone(&ticket),
            );
            async move {
                let mut id = 0u64;
                while let Some(incoming) = ep.accept().await {
                    id = id.saturating_add(1);
                    tokio::spawn(wt_session(
                        incoming,
                        id,
                        Arc::clone(&active),
                        Arc::clone(&slots),
                        Arc::clone(&counters),
                        Arc::clone(&ticket),
                    ));
                }
            }
        };
        let tick = {
            let (active, counters, stop) =
                (Arc::clone(&active), Arc::clone(counters), Arc::clone(stop));
            async move {
                let t0 = tokio::time::Instant::now();
                let mut seq = 0u64;
                while !stop.load(Ordering::Relaxed) && Instant::now() < deadline {
                    seq = seq.saturating_add(1);
                    tokio::time::sleep_until(
                        t0 + Duration::from_nanos(seq.saturating_mul(PERIOD_NS)),
                    )
                    .await;
                    // encode once, send to every admitted session: the product's fan-out shape
                    let Ok(bytes) = nvtf(seq).encode_with_limit(NVTF_LIMIT) else {
                        ServerCounters::bump(&counters.send_errors);
                        continue;
                    };
                    let bytes = Bytes::from(bytes);
                    ServerCounters::bump(&counters.frames);
                    let sessions: Vec<web_transport_quinn::Session> =
                        lock(&active).iter().map(|(_, s)| s.clone()).collect();
                    for s in sessions {
                        if s.send_datagram(bytes.clone()).is_ok() {
                            ServerCounters::bump(&counters.sends);
                        } else {
                            ServerCounters::bump(&counters.send_errors);
                        }
                    }
                }
            }
        };
        tokio::select! {
            () = accept => {}
            () = tick => {}
        }
        let sessions: Vec<web_transport_quinn::Session> =
            lock(&active).drain(..).map(|(_, s)| s).collect();
        // each session's own task adds its transmit count when it ends, during the wait below
        for s in sessions {
            s.close(0, b"done");
        }
        ep.close(0u32.into(), b"done");
        let _ = tokio::time::timeout(Duration::from_secs(3), ep.wait_idle()).await;
        Ok::<(), Error>(())
    })
}

async fn wt_session(
    incoming: quinn::Incoming,
    id: u64,
    active: Arc<Mutex<Vec<(u64, web_transport_quinn::Session)>>>,
    slots: Arc<Mutex<Slots>>,
    counters: Arc<ServerCounters>,
    ticket: Arc<Vec<u8>>,
) {
    let Ok(conn) = incoming.await else { return };
    let Ok(request) = web_transport_quinn::Request::accept(conn).await else {
        return;
    };
    // accept, then close with a code, so the client can observe why (SEAM-18 §3.22 close codes)
    let Ok(session) = request.ok().await else {
        return;
    };
    // plan-check H1: the slot is taken at establishment, before the hello
    let reserved = lock(&slots).try_reserve();
    if !reserved {
        ServerCounters::bump(&counters.refused_ceiling);
        session.close(CLOSE_CEILING, b"session ceiling reached");
        let _ = tokio::time::timeout(Duration::from_secs(1), session.closed()).await;
        return;
    }
    let _slot = SlotGuard(Arc::clone(&slots));
    // SEAM-12 OD-NET-22: default (a), the ticket is the first message on the first bidirectional stream, within 5 s
    let hello = tokio::time::timeout(HELLO_WAIT, async {
        let (send, mut recv) = session.accept_bi().await.ok()?;
        let raw = recv.read_to_end(MAX_HELLO).await.ok()?;
        Some((send, raw))
    })
    .await;
    let presented = match &hello {
        Ok(Some((_, raw))) => serde_json::from_slice::<Value>(raw)
            .ok()
            .filter(|v| v.get("type").and_then(Value::as_str) == Some("hello"))
            .and_then(|v| v.get("ticket").and_then(Value::as_str).and_then(unhex)),
        _ => None,
    };
    let Ok(Some((mut send, _))) = hello else {
        ServerCounters::bump(&counters.refused_ticket);
        session.close(CLOSE_TICKET_INVALID, b"no hello");
        let _ = tokio::time::timeout(Duration::from_secs(1), session.closed()).await;
        return;
    };
    if !presented.is_some_and(|t| ticket_eq(&t, &ticket)) {
        ServerCounters::bump(&counters.refused_ticket);
        session.close(CLOSE_TICKET_INVALID, b"invalid ticket");
        let _ = tokio::time::timeout(Duration::from_secs(1), session.closed()).await;
        return;
    }
    let ack =
        json!({"type": "hello-ack", "max_datagram": NVTF_LIMIT, "period_us": PERIOD_NS / 1_000});
    if send.write_all(ack.to_string().as_bytes()).await.is_err() || send.finish().is_err() {
        return;
    }
    lock(&active).push((id, session.clone()));
    let _ = session.closed().await;
    lock(&active).retain(|(i, _)| *i != id);
    // datagrams quinn put on the wire for this session, against `sends` (accepted by send_datagram)
    counters.quic_tx.fetch_add(
        quinn::Connection::stats(&session).frame_tx.datagram,
        Ordering::Relaxed,
    );
}

struct SseHub {
    event: Mutex<(u64, Arc<Vec<u8>>)>,
    cv: Condvar,
}

/// One event of about 2 KiB: `id`, `event: delta` and a JSON body padded to size.
fn sse_event(seq: u64) -> Vec<u8> {
    let head = format!("id: {seq}\nevent: delta\ndata: {{\"seq\":{seq},\"racks\":\"");
    let tail = "\"}\n\n";
    let pad = SSE_EVENT_BYTES.saturating_sub(head.len().saturating_add(tail.len()));
    let mut v = head.into_bytes();
    v.extend(std::iter::repeat_n(b'r', pad));
    v.extend_from_slice(tail.as_bytes());
    v
}

fn serve_sse(
    cert: &CertificateDer<'static>,
    key: &PrivatePkcs8KeyDer<'static>,
    ticket: Vec<u8>,
    slots: &Arc<Mutex<Slots>>,
    stop: &Arc<AtomicBool>,
    counters: &Arc<ServerCounters>,
    deadline: Instant,
) -> Result<(), Error> {
    let cfg = Arc::new(server_tls(cert, key, b"http/1.1")?);
    // SEAM-12 INV-NET-01: loopback only
    let l = TcpListener::bind("127.0.0.1:0")?;
    l.set_nonblocking(true)?;
    println!("ready {} {}", l.local_addr()?.port(), hex(cert.as_ref()));
    let hub = Arc::new(SseHub {
        event: Mutex::new((0, Arc::new(Vec::new()))),
        cv: Condvar::new(),
    });
    let ticket = Arc::new(ticket);
    let ticker = {
        let (hub, stop, counters) = (Arc::clone(&hub), Arc::clone(stop), Arc::clone(counters));
        thread::Builder::new()
            .name("sse-tick".to_owned())
            .spawn(move || {
                let t0 = Instant::now();
                let mut seq = 0u64;
                while !stop.load(Ordering::Relaxed) && Instant::now() < deadline {
                    seq = seq.saturating_add(1);
                    let due = t0
                        .checked_add(Duration::from_secs(seq))
                        .unwrap_or_else(Instant::now);
                    thread::sleep(due.saturating_duration_since(Instant::now()));
                    *lock(&hub.event) = (seq, Arc::new(sse_event(seq)));
                    ServerCounters::bump(&counters.frames);
                    hub.cv.notify_all();
                }
                stop.store(true, Ordering::Relaxed);
                hub.cv.notify_all();
            })?
    };
    let mut conns: Vec<JoinHandle<()>> = Vec::new();
    let mut n = 0u64;
    while !stop.load(Ordering::Relaxed) && Instant::now() < deadline {
        match l.accept() {
            Ok((tcp, _)) => {
                n = n.saturating_add(1);
                // plan-check H1: the slot is counted at accept and released by a guard on every exit
                let reserved = lock(slots).try_reserve();
                let (cfg, hub, ticket, conn_slots, counters, stop) = (
                    Arc::clone(&cfg),
                    Arc::clone(&hub),
                    Arc::clone(&ticket),
                    Arc::clone(slots),
                    Arc::clone(counters),
                    Arc::clone(stop),
                );
                let spawned =
                    thread::Builder::new()
                        .name(format!("sse-conn-{n}"))
                        .spawn(move || {
                            let guard = reserved.then(|| SlotGuard(conn_slots));
                            sse_conn(&cfg, tcp, guard.is_some(), &hub, &ticket, &counters, &stop);
                        });
                match spawned {
                    Ok(h) => conns.push(h),
                    Err(_) => {
                        if reserved {
                            lock(slots).release();
                        }
                    }
                }
            }
            Err(_) => thread::sleep(Duration::from_millis(10)),
        }
    }
    stop.store(true, Ordering::Relaxed);
    hub.cv.notify_all();
    let _ = ticker.join();
    for h in conns {
        let _ = h.join();
    }
    Ok(())
}

/// `(status, retry_after)` of a response head's status line and headers.
fn parse_response_head(head: &str) -> Option<(u16, Option<u64>)> {
    let mut lines = head.split("\r\n");
    let status: u16 = lines.next()?.split(' ').nth(1)?.parse().ok()?;
    let retry = lines.find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case("retry-after")
            .then(|| v.trim().parse().ok())?
    });
    Some((status, retry))
}

/// The bearer token of a request head, hex-decoded.
fn bearer(head: &str) -> Option<Vec<u8>> {
    head.split("\r\n").skip(1).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        if !k.trim().eq_ignore_ascii_case("authorization") {
            return None;
        }
        unhex(v.trim().strip_prefix("Bearer ")?.trim())
    })
}

/// Reads a bounded head (`\r\n\r\n`-terminated, at most 8 KiB, within the stream's timeouts).
fn read_head<S: Read>(s: &mut S) -> Option<String> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 512];
    let started = Instant::now();
    loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            return String::from_utf8(buf.get(..i)?.to_vec()).ok();
        }
        if buf.len() > HEAD_CAP || started.elapsed() > IO_TIMEOUT {
            return None;
        }
        let n = s.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(chunk.get(..n)?);
    }
}

const BODY_503: &str =
    r#"{"status":503,"title":"session ceiling reached","detail":"stand-in relay; retry later"}"#;

fn sse_conn(
    cfg: &Arc<rustls::ServerConfig>,
    tcp: TcpStream,
    admitted: bool,
    hub: &SseHub,
    ticket: &[u8],
    counters: &ServerCounters,
    stop: &AtomicBool,
) {
    if tcp.set_nonblocking(false).is_err()
        || tcp.set_read_timeout(Some(IO_TIMEOUT)).is_err()
        || tcp.set_write_timeout(Some(IO_TIMEOUT)).is_err()
        || tcp.set_nodelay(true).is_err()
    {
        return;
    }
    let Ok(conn) = rustls::ServerConnection::new(Arc::clone(cfg)) else {
        return;
    };
    let mut s = rustls::StreamOwned::new(conn, tcp);
    let Some(head) = read_head(&mut s) else {
        return;
    };
    if !admitted {
        // the bounded refusal: a fixed small body, Retry-After, then close (design note P-44)
        ServerCounters::bump(&counters.refused_ceiling);
        let _ = write!(
            s,
            "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 1\r\nContent-Type: application/problem+json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{BODY_503}",
            BODY_503.len()
        );
        let _ = s.flush();
        s.conn.send_close_notify();
        let _ = s.flush();
        return;
    }
    let path_ok = head
        .split("\r\n")
        .next()
        .is_some_and(|l| l.starts_with(&format!("GET {SSE_PATH} ")));
    if !path_ok || !bearer(&head).is_some_and(|t| ticket_eq(&t, ticket)) {
        ServerCounters::bump(&counters.refused_ticket);
        let _ = write!(
            s,
            "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        let _ = s.flush();
        return;
    }
    if write!(
        s,
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-store\r\n\r\n"
    )
    .and_then(|()| s.flush())
    .is_err()
    {
        return;
    }
    let mut last = lock(&hub.event).0;
    loop {
        let ev = {
            let mut g = lock(&hub.event);
            while g.0 == last && !stop.load(Ordering::Relaxed) {
                g = hub
                    .cv
                    .wait_timeout(g, Duration::from_secs(2))
                    .map(|(g, _)| g)
                    .unwrap_or_else(|e| e.into_inner().0);
            }
            if stop.load(Ordering::Relaxed) {
                return;
            }
            last = g.0;
            Arc::clone(&g.1)
        };
        if s.write_all(&ev).and_then(|()| s.flush()).is_err() {
            ServerCounters::bump(&counters.send_errors);
            return;
        }
        ServerCounters::bump(&counters.sends);
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Driver role
// ---------------------------------------------------------------------------------------------------------------

/// The server child; killed and reaped on every exit path.
struct Server {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<String>,
    pid: String,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stdin.take();
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}

impl Server {
    fn cap(&mut self, n: u64) -> Result<(), Error> {
        let s = self
            .stdin
            .as_mut()
            .ok_or_else(|| unhealthy("server-stdin"))?;
        writeln!(s, "cap {n}").and_then(|()| s.flush())?;
        // the server reads stdin on its own thread; give it a moment before the refusal test
        thread::sleep(Duration::from_millis(200));
        Ok(())
    }

    /// Ends the server (end of stdin), waits for its exit and returns its summary JSON.
    fn finish(&mut self) -> Result<Value, Error> {
        self.stdin.take();
        let t0 = Instant::now();
        let mut summary = None;
        while t0.elapsed() < Duration::from_secs(15) {
            if let Ok(l) = self.lines.recv_timeout(Duration::from_millis(200))
                && let Ok(v) = serde_json::from_str::<Value>(&l)
            {
                summary = Some(v);
            }
            if let Ok(Some(st)) = self.child.try_wait() {
                while let Ok(l) = self.lines.try_recv() {
                    if let Ok(v) = serde_json::from_str::<Value>(&l) {
                        summary = Some(v);
                    }
                }
                if !st.success() {
                    return Err(failed(&format!("server-exit:{st}")));
                }
                return summary.ok_or_else(|| failed("server-no-summary"));
            }
        }
        Err(failed("server-did-not-stop"))
    }
}

/// `(port, certificate)` of the server's `ready` line.
fn parse_ready(line: &str) -> Option<(u16, CertificateDer<'static>)> {
    let mut p = line.strip_prefix("ready ")?.split(' ');
    let port = p.next()?.parse().ok()?;
    let der = unhex(p.next()?)?;
    Some((port, CertificateDer::from(der)))
}

fn start_server(
    kind: Kind,
    max: u64,
    seconds: u64,
    ticket: &[u8],
) -> Result<(Server, u16, CertificateDer<'static>), Error> {
    let mut child = Command::new(SELF)
        .args([
            "--serve",
            kind.name(),
            "--max-sessions",
            &max.to_string(),
            "--seconds",
            &seconds.to_string(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| unhealthy(&format!("spawn:{e}")))?;
    let out = child
        .stdout
        .take()
        .ok_or_else(|| unhealthy("server-stdout"))?;
    let mut stdin = child.stdin.take();
    let pid = child.id().to_string();
    let (tx, rx) = channel();
    thread::Builder::new()
        .name("srv-out".to_owned())
        .spawn(move || {
            for l in BufReader::new(out).lines().map_while(Result::ok) {
                if tx.send(l).is_err() {
                    break;
                }
            }
        })
        .map_err(|e| unhealthy(&format!("thread:{e}")))?;
    if let Some(s) = stdin.as_mut() {
        writeln!(s, "{}", hex(ticket))
            .and_then(|()| s.flush())
            .map_err(|e| unhealthy(&format!("ticket:{e}")))?;
    }
    let mut server = Server {
        child,
        stdin,
        lines: rx,
        pid,
    };
    let line = server
        .lines
        .recv_timeout(READY_WAIT)
        .map_err(|_| unhealthy("server-not-ready"))?;
    let (port, cert) = parse_ready(&line).ok_or_else(|| unhealthy("server-ready-line"))?;
    if matches!(server.child.try_wait(), Ok(Some(_))) {
        return Err(unhealthy("server-exited"));
    }
    Ok((server, port, cert))
}

/// One client session as the driver sees it.
struct ClientSession {
    received: Arc<AtomicU64>,
    events: Arc<Mutex<Vec<Duration>>>,
    established: Arc<AtomicBool>,
    ended: Arc<AtomicBool>,
    close_code: Arc<Mutex<Option<u32>>>,
    status: StatusCell,
    /// QUIC DATAGRAM frames that reached this connection (quinn stats), against `received` read by the application
    quic_rx: Arc<AtomicU64>,
    /// packets quinn declared lost on this connection's path
    quic_lost: Arc<AtomicU64>,
}

/// An SSE client's response status and `Retry-After`, once seen.
type StatusCell = Arc<Mutex<Option<(u16, Option<u64>)>>>;

impl ClientSession {
    fn new() -> Self {
        ClientSession {
            received: Arc::new(AtomicU64::new(0)),
            events: Arc::new(Mutex::new(Vec::new())),
            established: Arc::new(AtomicBool::new(false)),
            ended: Arc::new(AtomicBool::new(false)),
            close_code: Arc::new(Mutex::new(None)),
            status: Arc::new(Mutex::new(None)),
            quic_rx: Arc::new(AtomicU64::new(0)),
            quic_lost: Arc::new(AtomicU64::new(0)),
        }
    }
    fn handles(&self) -> ClientSession {
        ClientSession {
            received: Arc::clone(&self.received),
            events: Arc::clone(&self.events),
            established: Arc::clone(&self.established),
            ended: Arc::clone(&self.ended),
            close_code: Arc::clone(&self.close_code),
            status: Arc::clone(&self.status),
            quic_rx: Arc::clone(&self.quic_rx),
            quic_lost: Arc::clone(&self.quic_lost),
        }
    }
}

fn close_code(e: &web_transport_quinn::SessionError) -> Option<u32> {
    match e {
        web_transport_quinn::SessionError::WebTransportError(
            web_transport_quinn::WebTransportError::Closed(code, _),
        ) => Some(*code),
        _ => None,
    }
}

/// One WebTransport client session: connect, hello with `ticket`, then count datagrams until closed.
async fn wt_client(
    ep: quinn::Endpoint,
    addr: SocketAddr,
    ticket: Arc<Vec<u8>>,
    c: ClientSession,
    stop: Arc<AtomicBool>,
) {
    let run = async {
        let conn = ep.connect(addr, "localhost").ok()?.await.ok()?;
        let url: url::Url = "https://localhost/v1/telemetry/racks/fast".parse().ok()?;
        let session = web_transport_quinn::Session::connect(conn, ConnectRequest::new(url))
            .await
            .ok()?;
        let hello = json!({"type": "hello", "ticket": hex(&ticket), "schemas": ["nvtf.1"],
                           "require_unreliable": true});
        if let Ok((mut s, mut r)) = session.open_bi().await {
            let _ = s.write_all(hello.to_string().as_bytes()).await;
            let _ = s.finish();
            if let Ok(Ok(b)) =
                tokio::time::timeout(Duration::from_secs(5), r.read_to_end(MAX_HELLO)).await
                && String::from_utf8_lossy(&b).contains("hello-ack")
            {
                c.established.store(true, Ordering::Relaxed);
            }
        }
        // one timer for the whole loop: a sleep rebuilt per iteration would never fire while datagrams flow
        let mut tick = tokio::time::interval(Duration::from_millis(200));
        loop {
            tokio::select! {
                d = session.read_datagram() => match d {
                    Ok(_) => { c.received.fetch_add(1, Ordering::Relaxed); }
                    Err(e) => { *lock(&c.close_code) = close_code(&e); break; }
                },
                _ = tick.tick() => {
                    // where datagrams are lost: QUIC-level arrivals against what the application read
                    // the QUIC connection's own stats (Session::stats shadows them with WebTransport-level ones)
                    let st = quinn::Connection::stats(&session);
                    c.quic_rx.store(st.frame_rx.datagram, Ordering::Relaxed);
                    c.quic_lost.store(st.path.lost_packets, Ordering::Relaxed);
                    if stop.load(Ordering::Relaxed) {
                        session.close(0, b"done");
                        break;
                    }
                }
            }
        }
        Some(())
    };
    let _ = run.await;
    c.ended.store(true, Ordering::Relaxed);
}

/// One SSE client: TLS, GET with the bearer ticket, then record each event's arrival.
fn sse_client(
    port: u16,
    cert: &CertificateDer<'static>,
    ticket: &[u8],
    c: &ClientSession,
    base: Instant,
    stop: &AtomicBool,
) {
    let run = || -> Option<()> {
        let cfg = Arc::new(client_tls(cert, b"http/1.1").ok()?);
        let tcp = TcpStream::connect(("127.0.0.1", port)).ok()?;
        tcp.set_read_timeout(Some(Duration::from_millis(500)))
            .ok()?;
        tcp.set_nodelay(true).ok()?;
        let name = rustls::pki_types::ServerName::try_from("localhost").ok()?;
        let conn = rustls::ClientConnection::new(cfg, name).ok()?;
        let mut s = rustls::StreamOwned::new(conn, tcp);
        write!(
            s,
            "GET {SSE_PATH} HTTP/1.1\r\nHost: localhost\r\nAccept: text/event-stream\r\n\
             Authorization: Bearer {}\r\n\r\n",
            hex(ticket)
        )
        .ok()?;
        s.flush().ok()?;
        let head = {
            let t0 = Instant::now();
            loop {
                match read_head(&mut s) {
                    Some(h) => break h,
                    None if t0.elapsed() < IO_TIMEOUT => {}
                    None => return None,
                }
            }
        };
        let st = parse_response_head(&head)?;
        *lock(&c.status) = Some(st);
        if st.0 != 200 {
            return Some(());
        }
        c.established.store(true, Ordering::Relaxed);
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4_096];
        while !stop.load(Ordering::Relaxed) {
            match s.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(chunk.get(..n)?);
                    while let Some(i) = buf.windows(2).position(|w| w == b"\n\n") {
                        let ev: Vec<u8> = buf.drain(..i.saturating_add(2)).collect();
                        if ev.starts_with(b"id: ") {
                            c.received.fetch_add(1, Ordering::Relaxed);
                            lock(&c.events).push(base.elapsed());
                        }
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) => {}
                Err(_) => break,
            }
        }
        Some(())
    };
    let _ = run();
    c.ended.store(true, Ordering::Relaxed);
}

/// Opens sessions on the driver: WebTransport on one `current_thread` runtime, SSE on one thread each.
enum Clients {
    Wt {
        rt: tokio::runtime::Runtime,
        /// One UDP socket per `SESSIONS_PER_ENDPOINT` sessions (see that constant)
        eps: Vec<quinn::Endpoint>,
        cfg: quinn::ClientConfig,
        opened: usize,
        addr: SocketAddr,
    },
    Sse {
        port: u16,
        cert: CertificateDer<'static>,
        base: Instant,
        threads: Vec<JoinHandle<()>>,
    },
}

impl Clients {
    fn new(kind: Kind, port: u16, cert: &CertificateDer<'static>) -> Result<Self, Error> {
        match kind {
            Kind::Wt => {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?;
                let cfg = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(
                    client_tls(cert, ALPN_H3)?,
                )?));
                Ok(Clients::Wt {
                    rt,
                    eps: Vec::new(),
                    cfg,
                    opened: 0,
                    addr: SocketAddr::from(([127, 0, 0, 1], port)),
                })
            }
            Kind::Sse => Ok(Clients::Sse {
                port,
                cert: cert.clone(),
                base: Instant::now(),
                threads: Vec::new(),
            }),
        }
    }

    /// The local UDP ports of the WebTransport client endpoints (none for SSE, which is TCP).
    fn udp_ports(&self) -> Vec<u16> {
        match self {
            Clients::Wt { eps, .. } => eps
                .iter()
                .filter_map(|e| e.local_addr().ok().map(|a| a.port()))
                .collect(),
            Clients::Sse { .. } => Vec::new(),
        }
    }

    fn base(&self) -> Option<Instant> {
        match self {
            Clients::Sse { base, .. } => Some(*base),
            Clients::Wt { .. } => None,
        }
    }

    fn open(
        &mut self,
        ticket: &Arc<Vec<u8>>,
        stop: &Arc<AtomicBool>,
    ) -> Result<ClientSession, Error> {
        let c = ClientSession::new();
        match self {
            Clients::Wt {
                rt,
                eps,
                cfg,
                opened,
                addr,
            } => {
                if *opened >= eps.len().saturating_mul(SESSIONS_PER_ENDPOINT) {
                    let _g = rt.enter();
                    // SEAM-12 INV-NET-01: loopback only
                    let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse()?)?;
                    ep.set_default_client_config(cfg.clone());
                    eps.push(ep);
                }
                let ep = eps.last().ok_or_else(|| unhealthy("client-endpoint"))?;
                *opened = opened.saturating_add(1);
                rt.spawn(wt_client(
                    ep.clone(),
                    *addr,
                    Arc::clone(ticket),
                    c.handles(),
                    Arc::clone(stop),
                ));
            }
            Clients::Sse {
                port,
                cert,
                base,
                threads,
            } => {
                let (port, cert, base, ticket, h, stop) = (
                    *port,
                    cert.clone(),
                    *base,
                    Arc::clone(ticket),
                    c.handles(),
                    Arc::clone(stop),
                );
                threads.push(
                    thread::Builder::new()
                        .name("sse-client".to_owned())
                        .spawn(move || sse_client(port, &cert, &ticket, &h, base, &stop))
                        .map_err(|e| unhealthy(&format!("client-thread:{e}")))?,
                );
            }
        }
        Ok(c)
    }

    /// Lets time pass: the WebTransport client tasks only run while the driver drives its runtime.
    fn wait(&self, d: Duration) {
        match self {
            // the timer is built inside the runtime: `sleep` needs a runtime context when it is created
            Clients::Wt { rt, .. } => rt.block_on(async move { tokio::time::sleep(d).await }),
            Clients::Sse { .. } => thread::sleep(d),
        }
    }

    fn shutdown(self, stop: &AtomicBool, sessions: &[ClientSession]) {
        stop.store(true, Ordering::Relaxed);
        match self {
            Clients::Wt { rt, eps, .. } => {
                rt.block_on(async {
                    let t0 = tokio::time::Instant::now();
                    while sessions.iter().any(|s| !s.ended.load(Ordering::Relaxed))
                        && t0.elapsed() < Duration::from_secs(5)
                    {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                    for ep in &eps {
                        ep.close(0u32.into(), b"done");
                    }
                    for ep in &eps {
                        let _ = tokio::time::timeout(Duration::from_secs(2), ep.wait_idle()).await;
                    }
                });
            }
            Clients::Sse { threads, .. } => {
                for t in threads {
                    let _ = t.join();
                }
            }
        }
    }
}

/// Waits until every session in `new` is established (or has ended), up to `ESTABLISH_WAIT`.
fn wait_established(clients: &Clients, new: &[ClientSession]) -> usize {
    let t0 = Instant::now();
    loop {
        let done = new
            .iter()
            .filter(|s| s.established.load(Ordering::Relaxed) || s.ended.load(Ordering::Relaxed))
            .count();
        if done == new.len() || t0.elapsed() > ESTABLISH_WAIT {
            return new
                .iter()
                .filter(|s| s.established.load(Ordering::Relaxed))
                .count();
        }
        clients.wait(Duration::from_millis(50));
    }
}

/// Every session delivered to over a window: rate for WebTransport, the largest gap for SSE.
#[derive(Debug, Default, Clone, Copy)]
struct Delivery {
    ok: bool,
    min_rate_hz: f64,
    max_gap_ms: u128,
}

fn delivery(
    kind: Kind,
    sessions: &[ClientSession],
    before: &[u64],
    secs: f64,
    window: Option<(Duration, Duration)>,
) -> Delivery {
    match kind {
        Kind::Wt => {
            let mut min = f64::INFINITY;
            let mut ok = true;
            for (s, b) in sessions.iter().zip(before) {
                let got = s.received.load(Ordering::Relaxed).saturating_sub(*b);
                ok &= rate_ok(got, secs);
                #[allow(clippy::cast_precision_loss)]
                let r = got as f64 / secs.max(f64::EPSILON);
                min = min.min(r);
            }
            Delivery {
                ok,
                min_rate_hz: if min.is_finite() { min } else { 0.0 },
                max_gap_ms: 0,
            }
        }
        Kind::Sse => {
            let (start, end) = window.unwrap_or_default();
            let worst = sessions
                .iter()
                .map(|s| max_gap(&lock(&s.events), start, end))
                .max()
                .unwrap_or_default();
            Delivery {
                ok: worst <= SSE_GAP_MAX,
                min_rate_hz: 0.0,
                max_gap_ms: worst.as_millis(),
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StopReason {
    Cap,
    Resource,
    DeliveryDegraded,
    ClientBound,
}

impl StopReason {
    fn name(self) -> &'static str {
        match self {
            StopReason::Cap => "cap",
            StopReason::Resource => "resource",
            StopReason::DeliveryDegraded => "delivery-degraded",
            StopReason::ClientBound => "client-bound",
        }
    }
}

/// Why stepping stops after a held step, if it does (plan-check H2: a degraded step while the driver itself is at
/// ≥ 0.9 core is the client's limit, never the server's).
fn client_bound(client_cores: f64, client_socket_drops: u64) -> bool {
    client_cores >= CLIENT_BOUND_CORES || client_socket_drops > 0
}

fn step_verdict(
    server_cores: f64,
    server_rss_kib: u64,
    client_cores: f64,
    client_socket_drops: u64,
    delivered: bool,
) -> Option<StopReason> {
    if !delivered {
        // the client's own limits: a full core, or datagrams its own sockets discarded (never the server's doing)
        return Some(if client_bound(client_cores, client_socket_drops) {
            StopReason::ClientBound
        } else {
            StopReason::DeliveryDegraded
        });
    }
    (server_cores > CEIL_CORES || server_rss_kib > CEIL_RSS_KIB).then_some(StopReason::Resource)
}

/// `(application reads, QUIC datagram arrivals, packets quinn declared lost)` summed over the sessions.
fn layer_counts(sessions: &[ClientSession]) -> (u64, u64, u64) {
    sessions.iter().fold((0, 0, 0), |(a, q, l), s| {
        (
            a.saturating_add(s.received.load(Ordering::Relaxed)),
            q.saturating_add(s.quic_rx.load(Ordering::Relaxed)),
            l.saturating_add(s.quic_lost.load(Ordering::Relaxed)),
        )
    })
}

/// `(RcvbufErrors, SndbufErrors)` of the `Udp:` line of a `/proc/net/snmp` text: the kernel's own count of UDP
/// datagrams dropped for a full socket buffer, system-wide (an oracle independent of quinn and of the probe).
fn parse_udp_errors(s: &str) -> Option<(u64, u64)> {
    let mut udp = s.lines().filter(|l| l.starts_with("Udp: "));
    let names: Vec<&str> = udp.next()?.split_whitespace().collect();
    let values: Vec<&str> = udp.next()?.split_whitespace().collect();
    let at = |n: &str| -> Option<u64> {
        let i = names.iter().position(|x| *x == n)?;
        values.get(i)?.parse().ok()
    };
    Some((at("RcvbufErrors")?, at("SndbufErrors")?))
}

/// Drops (last column of `/proc/net/udp`) summed over the sockets bound to one of `ports` on 127.0.0.1: the
/// kernel's per-socket count of datagrams discarded for a full receive buffer, which places a loss on the client's
/// or the server's socket.
fn parse_udp_drops(s: &str, ports: &[u16]) -> u64 {
    s.lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let (ip, port) = f.get(1)?.split_once(':')?;
            let port = u16::from_str_radix(port, 16).ok()?;
            (ip == "0100007F" && ports.contains(&port)).then_some(())?;
            f.last()?.parse::<u64>().ok()
        })
        .fold(0u64, u64::saturating_add)
}

fn udp_drops(ports: &[u16]) -> Option<u64> {
    Some(parse_udp_drops(
        &std::fs::read_to_string("/proc/net/udp").ok()?,
        ports,
    ))
}

fn udp_errors() -> Option<(u64, u64)> {
    parse_udp_errors(&std::fs::read_to_string("/proc/net/snmp").ok()?)
}

fn system_ns() -> Option<u64> {
    std::fs::read_to_string("/proc/schedstat")
        .ok()
        .and_then(|s| parse_schedstat_ns(&s))
}

fn self_ticks() -> Option<u64> {
    stat_ticks(&std::fs::read_to_string("/proc/self/stat").ok()?)
}

fn drive(kind: Kind, max: u64, steps: &[u64], hold: u64) -> Result<(), Error> {
    let (_, ceiling_ok, _, _) = kind.markers();
    // harness pre-gate: without /proc there is nothing to measure
    self_ticks().ok_or_else(|| unhealthy("proc-self"))?;
    let ticket = Arc::new(random_ticket()?);
    let budget = u64::try_from(steps.len())
        .unwrap_or(u64::MAX)
        .saturating_mul(hold.saturating_add(20))
        .saturating_add(60)
        .min(600);
    let (mut server, port, cert) = start_server(kind, max, budget, &ticket)?;
    let mut clients = Clients::new(kind, port, &cert)?;
    let stop = Arc::new(AtomicBool::new(false));

    // the ticket gate, before stepping: a wrong ticket is refused and never holds a session
    let wrong = Arc::new(vec![0u8; ticket.len()]);
    let probe = clients.open(&wrong, &stop)?;
    let t0 = Instant::now();
    while !probe.ended.load(Ordering::Relaxed)
        && lock(&probe.status).is_none()
        && t0.elapsed() < Duration::from_secs(8)
    {
        clients.wait(Duration::from_millis(50));
    }
    let gate = match kind {
        Kind::Wt => *lock(&probe.close_code) == Some(CLOSE_TICKET_INVALID),
        Kind::Sse => lock(&probe.status).map(|s| s.0) == Some(401),
    };
    if !gate || probe.established.load(Ordering::Relaxed) {
        return Err(failed("ticket-gate"));
    }

    let mut sessions: Vec<ClientSession> = Vec::new();
    let mut rows: Vec<Value> = Vec::new();
    let mut points_cpu: Vec<(f64, f64)> = Vec::new();
    let mut points_rss: Vec<(f64, f64)> = Vec::new();
    let mut stop_reason = StopReason::Cap;
    for &k in steps {
        let mut new = Vec::new();
        while u64::try_from(sessions.len().saturating_add(new.len())).unwrap_or(u64::MAX) < k {
            new.push(clients.open(&ticket, &stop)?);
        }
        let up = wait_established(&clients, &new);
        let first = sessions.is_empty();
        sessions.extend(new);
        let want = usize::try_from(k).unwrap_or(usize::MAX);
        let established = sessions
            .iter()
            .filter(|s| s.established.load(Ordering::Relaxed) && !s.ended.load(Ordering::Relaxed))
            .count();
        if established < want {
            return Err(if first {
                unhealthy(&format!("step-1-not-established:{up}"))
            } else {
                failed(&format!("not-established:{established}/{k}"))
            });
        }
        // hold and measure
        let before: Vec<u64> = sessions
            .iter()
            .map(|s| s.received.load(Ordering::Relaxed))
            .collect();
        let (lost_a, udp_a) = (layer_counts(&sessions), udp_errors());
        let client_ports = clients.udp_ports();
        let (cdrop_a, sdrop_a) = (udp_drops(&client_ports), udp_drops(&[port]));
        let (a, me_a, sys_a, ta) = (
            proc_point(&server.pid).ok_or_else(|| unhealthy("server-proc"))?,
            self_ticks().ok_or_else(|| unhealthy("proc-self"))?,
            system_ns(),
            Instant::now(),
        );
        let w0 = clients.base().map(|b| b.elapsed());
        clients.wait(Duration::from_secs(hold));
        let w1 = clients.base().map(|b| b.elapsed());
        let (b, me_b, sys_b, secs) = (
            proc_point(&server.pid).ok_or_else(|| unhealthy("server-proc"))?,
            self_ticks().ok_or_else(|| unhealthy("proc-self"))?,
            system_ns(),
            ta.elapsed().as_secs_f64(),
        );
        let server_cores = cores(b.ticks.saturating_sub(a.ticks), secs);
        let client_cores = cores(me_b.saturating_sub(me_a), secs);
        let system_cores = match (sys_a, sys_b) {
            #[allow(clippy::cast_precision_loss)]
            (Some(x), Some(y)) => Some(y.saturating_sub(x) as f64 / 1e9 / secs),
            _ => None,
        };
        let d = delivery(kind, &sessions, &before, secs, w0.zip(w1));
        #[allow(clippy::cast_precision_loss)]
        let kf = k as f64;
        #[allow(clippy::cast_precision_loss)]
        let rss = b.rss_kib as f64;
        // where delivery is lost, layer by layer: application reads vs QUIC arrivals vs quinn loss vs kernel drops
        let (lost_b, udp_b) = (layer_counts(&sessions), udp_errors());
        let (cdrop_b, sdrop_b) = (udp_drops(&client_ports), udp_drops(&[port]));
        let client_socket_drops = cdrop_a.zip(cdrop_b).map(|(x, y)| y.saturating_sub(x));
        let layers = json!({
            "app_rx": lost_b.0.saturating_sub(lost_a.0),
            "quic_rx": lost_b.1.saturating_sub(lost_a.1),
            "quic_lost_packets": lost_b.2.saturating_sub(lost_a.2),
            "udp_rcvbuf_errors": udp_a.zip(udp_b).map(|(x, y)| y.0.saturating_sub(x.0)),
            "udp_sndbuf_errors": udp_a.zip(udp_b).map(|(x, y)| y.1.saturating_sub(x.1)),
            "client_socket_drops": client_socket_drops,
            "server_socket_drops": sdrop_a.zip(sdrop_b).map(|(x, y)| y.saturating_sub(x)),
        });
        rows.push(json!({"sessions": k, "seconds": secs, "server_cores": server_cores,
                         "server_rss_kib": b.rss_kib, "server_threads": b.threads,
                         "client_cores": client_cores, "system_runtime_cores": system_cores,
                         "delivered": d.ok, "min_rate_hz": d.min_rate_hz, "max_gap_ms": d.max_gap_ms,
                         "layers": layers}));
        if let Some(r) = step_verdict(
            server_cores,
            b.rss_kib,
            client_cores,
            client_socket_drops.unwrap_or(0),
            d.ok,
        ) {
            stop_reason = r;
            if r == StopReason::Resource {
                points_cpu.push((kf, server_cores));
                points_rss.push((kf, rss));
            }
            break;
        }
        points_cpu.push((kf, server_cores));
        points_rss.push((kf, rss));
    }

    // the refusal pair at the final count c of live sessions (a session that died holds no server slot, so counting it
    // would let c+1 in and blame the server): lower the cap to c unless it already is
    let live = sessions
        .iter()
        .filter(|s| s.established.load(Ordering::Relaxed) && !s.ended.load(Ordering::Relaxed))
        .count();
    let c = u64::try_from(live).unwrap_or(u64::MAX);
    if c != max {
        server.cap(c)?;
    }
    let before: Vec<u64> = sessions
        .iter()
        .map(|s| s.received.load(Ordering::Relaxed))
        .collect();
    let (me_a, ta) = (self_ticks().unwrap_or(0), Instant::now());
    let w0 = clients.base().map(|b| b.elapsed());
    let extra = clients.open(&ticket, &stop)?;
    let drops_a = udp_drops(&clients.udp_ports()).unwrap_or(0);
    clients.wait(REFUSAL_WATCH);
    let w1 = clients.base().map(|b| b.elapsed());
    let secs = ta.elapsed().as_secs_f64();
    let client_cores = cores(self_ticks().unwrap_or(0).saturating_sub(me_a), secs);
    let client_drops = udp_drops(&clients.udp_ports())
        .unwrap_or(0)
        .saturating_sub(drops_a);
    let preserve = delivery(kind, &sessions, &before, secs, w0.zip(w1));
    let deny = match kind {
        Kind::Wt => {
            *lock(&extra.close_code) == Some(CLOSE_CEILING)
                && extra.received.load(Ordering::Relaxed) == 0
        }
        Kind::Sse => {
            let st = *lock(&extra.status);
            st.is_some_and(|(code, retry)| code == 503 && retry.is_some())
                && extra.received.load(Ordering::Relaxed) == 0
        }
    } && !extra.established.load(Ordering::Relaxed);
    let refusal = json!({"count": c, "deny_ok": deny, "preserve_ok": preserve.ok,
                         "extra_close_code": *lock(&extra.close_code),
                         "extra_status": lock(&extra.status).map(|s| s.0),
                         "min_rate_hz": preserve.min_rate_hz, "max_gap_ms": preserve.max_gap_ms,
                         "client_cores": client_cores});
    let mut all = sessions;
    all.push(probe);
    all.push(extra);
    clients.shutdown(&stop, &all);
    let summary = server.finish()?;
    // the server's own oracle, independent of the clients
    let srv_ceiling = summary
        .get("refused_ceiling")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let srv_ticket = summary
        .get("refused_ticket")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let slope =
        |p: &[(f64, f64)]| least_squares(p).map(|(s, i)| json!({"per_session": s, "intercept": i}));
    println!(
        "{}",
        json!({
            "probe": if kind == Kind::Wt { "P-43" } else { "P-44" },
            "kind": kind.name(), "max_sessions": max, "hold_seconds": hold,
            // one tick over a hold: below this a step's CPU figure is not measured, only bounded
            "cpu_resolution_cores": cores(1, f64::from(u32::try_from(hold).unwrap_or(u32::MAX))),
            "stop": stop_reason.name(), "count_at_stop": c,
            "steps": rows,
            "server_cores_slope": slope(&points_cpu), "server_rss_kib_slope": slope(&points_rss),
            "refusal": refusal, "server": summary,
            "labels": [
                "loopback on one machine: client_cores reported separately",
                "slopes are process-attributed; loopback kernel work is only partly in the server's ticks",
                if kind == Kind::Sse {
                    "bound: SEAM-18 §8 publisher figures as a stand-in (no SSE relay ceiling is stated)"
                } else {
                    "bound: SEAM-18 §8 [PROPOSED] publisher ceilings (1 core, 256 MiB)"
                }
            ],
        })
    );
    if !(deny && preserve.ok) {
        if !preserve.ok && client_bound(client_cores, client_drops) {
            return Err(unhealthy("client-bound"));
        }
        return Err(failed(if deny {
            "starved-after-refusal"
        } else {
            "refusal"
        }));
    }
    if srv_ceiling == 0 || srv_ticket == 0 {
        return Err(failed("server-oracle"));
    }
    println!("{ceiling_ok}");
    Ok(())
}

fn main() -> std::process::ExitCode {
    use std::process::ExitCode;
    let args: Vec<String> = std::env::args().skip(1).collect();
    let role = match parse_args(&args) {
        Ok(r) => r,
        Err(e) => {
            // no kind is known yet, so the marker names the probe rather than P-43 or P-44
            println!("nv-stx-session-probe-fail:args:{e}");
            return ExitCode::FAILURE;
        }
    };
    match role {
        Role::Serve { kind, max, seconds } => match serve(kind, max, seconds) {
            // the server reports nothing but its ready line and summary; the driver judges it by its exit status
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::from(2),
        },
        Role::Driver {
            kind,
            max,
            steps,
            hold,
        } => {
            let (done, _, fail, unh) = kind.markers();
            match drive(kind, max, &steps, hold) {
                Ok(()) => {
                    println!("{done}");
                    ExitCode::SUCCESS
                }
                Err(e) if e.downcast_ref::<Unhealthy>().is_some() => {
                    println!("{unh}{e}");
                    ExitCode::from(2)
                }
                Err(e) => {
                    println!("{fail}{e}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_owned()).collect()
    }

    #[test]
    fn p43_arguments_are_bounded_and_roles_exclusive() {
        assert_eq!(
            parse_args(&s(&["--kind", "wt"])),
            Ok(Role::Driver {
                kind: Kind::Wt,
                max: 256,
                steps: default_steps(256),
                hold: 4
            })
        );
        assert_eq!(
            parse_args(&s(&[
                "--serve",
                "sse",
                "--max-sessions",
                "8",
                "--seconds",
                "30"
            ])),
            Ok(Role::Serve {
                kind: Kind::Sse,
                max: 8,
                seconds: 30
            })
        );
        for bad in [
            s(&[]),
            s(&["--kind", "wt", "--serve", "wt"]),
            s(&["--kind", "tcp"]),
            s(&["--kind", "wt", "--max-sessions", "0"]),
            s(&["--kind", "wt", "--max-sessions", "1025"]),
            s(&["--kind", "wt", "--hold-seconds", "1"]),
            s(&["--kind", "wt", "--seconds", "30"]),
            s(&["--serve", "wt", "--steps", "1,2"]),
            s(&["--kind", "wt", "--bind", "0.0.0.0:1"]),
            s(&["--kind", "wt", "--kind", "sse"]),
        ] {
            assert!(parse_args(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn p43_steps_are_powers_of_two_ending_at_the_ceiling() {
        assert_eq!(default_steps(1), vec![1]);
        assert_eq!(default_steps(8), vec![1, 2, 4, 8]);
        assert_eq!(default_steps(12), vec![1, 2, 4, 8, 12]);
        assert_eq!(default_steps(256).len(), 9);
        assert_eq!(parse_steps("1,3,9", 16), Ok(vec![1, 3, 9]));
        for bad in ["", "2,2", "4,2", "0,1", "1,17", "1,x"] {
            assert!(parse_steps(bad, 16).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn p43_slots_never_exceed_the_cap_under_interleaving() {
        let mut sl = Slots::new(3);
        // a burst of reserves before any release: only the cap succeed
        let got: Vec<bool> = (0..6).map(|_| sl.try_reserve()).collect();
        assert_eq!(got, [true, true, true, false, false, false]);
        assert_eq!(sl.peak, 3);
        sl.release();
        assert!(sl.try_reserve());
        assert!(!sl.try_reserve());
        // a lowered cap refuses new sessions while existing ones keep their slots
        sl.set_cap(2);
        assert!(!sl.try_reserve());
        sl.release();
        sl.release();
        assert!(sl.try_reserve());
        assert!(!sl.try_reserve());
        assert!(sl.held <= sl.cap);
    }

    #[test]
    fn p43_least_squares_and_delivery_checks() {
        let (m, b) = least_squares(&[(1.0, 3.0), (2.0, 5.0), (4.0, 9.0)]).unwrap();
        assert!((m - 2.0).abs() < 1e-9 && (b - 1.0).abs() < 1e-9);
        assert_eq!(least_squares(&[(1.0, 1.0)]), None);
        assert_eq!(least_squares(&[(2.0, 1.0), (2.0, 5.0)]), None);
        // 30 Hz over 4 s is 120 datagrams; the floor is half
        assert!(rate_ok(60, 4.0));
        assert!(!rate_ok(59, 4.0));
        assert!(!rate_ok(0, 0.0));
        let ms = Duration::from_millis;
        // events every second inside [0.5 s, 4.5 s]
        let ev = [ms(1_000), ms(2_000), ms(3_000), ms(4_000)];
        assert_eq!(max_gap(&ev, ms(500), ms(4_500)), ms(1_000));
        // a stream that stopped after 2 s shows the time since its last event
        assert_eq!(max_gap(&ev[..2], ms(500), ms(4_500)), ms(2_500));
        assert_eq!(max_gap(&[], ms(0), ms(3_000)), ms(3_000));
    }

    #[test]
    fn p43_step_verdicts_separate_server_and_client_limits() {
        assert_eq!(step_verdict(0.2, 10_000, 0.1, 0, true), None);
        assert_eq!(
            step_verdict(1.2, 10_000, 0.1, 0, true),
            Some(StopReason::Resource)
        );
        assert_eq!(
            step_verdict(0.2, CEIL_RSS_KIB + 1, 0.1, 0, true),
            Some(StopReason::Resource)
        );
        assert_eq!(
            step_verdict(0.2, 10_000, 0.3, 0, false),
            Some(StopReason::DeliveryDegraded)
        );
        // plan-check H2: degraded delivery with the client at a full core is the client's limit
        assert_eq!(
            step_verdict(0.2, 10_000, 0.95, 0, false),
            Some(StopReason::ClientBound)
        );
        // ... and so is degraded delivery while the client's own sockets discarded datagrams
        assert_eq!(
            step_verdict(0.2, 10_000, 0.1, 2_528, false),
            Some(StopReason::ClientBound)
        );
        // client drops with full delivery change nothing
        assert_eq!(step_verdict(0.2, 10_000, 0.1, 5, true), None);
    }

    #[test]
    fn p44_http_heads_bearer_and_events() {
        assert_eq!(
            parse_response_head("HTTP/1.1 503 Service Unavailable\r\nRetry-After: 1\r\nX: y"),
            Some((503, Some(1)))
        );
        assert_eq!(
            parse_response_head("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream"),
            Some((200, None))
        );
        assert_eq!(parse_response_head("garbage"), None);
        let t = [0xabu8, 0x01, 0xff];
        let head = format!(
            "GET {SSE_PATH} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {}",
            hex(&t)
        );
        assert_eq!(bearer(&head), Some(t.to_vec()));
        assert_eq!(bearer("GET / HTTP/1.1\r\nAuthorization: Basic eA=="), None);
        assert_eq!(bearer("GET / HTTP/1.1\r\nHost: x"), None);
        assert!(ticket_eq(&t, &t));
        assert!(!ticket_eq(&t, &[0xab, 0x01]));
        assert!(!ticket_eq(&t, &[0xab, 0x01, 0xfe]));
        let ev = sse_event(7);
        assert_eq!(ev.len(), SSE_EVENT_BYTES);
        assert!(ev.starts_with(b"id: 7\n") && ev.ends_with(b"\n\n"));
        assert_eq!(
            ev.windows(2).filter(|w| *w == b"\n\n").count(),
            1,
            "one event"
        );
        let mut buf = [0u8; 3];
        let mut r: &[u8] = b"HTTP/1.1 200 OK\r\nA: b\r\n\r\nrest";
        assert_eq!(
            read_head(&mut r).as_deref(),
            Some("HTTP/1.1 200 OK\r\nA: b")
        );
        let _ = r.read(&mut buf);
    }

    #[test]
    fn p43_ready_line_hex_stat_and_schedstat() {
        let (port, cert) = parse_ready("ready 4433 0a0b").unwrap();
        assert_eq!(port, 4433);
        assert_eq!(cert.as_ref(), &[0x0a, 0x0b]);
        assert!(parse_ready("ready x 0a").is_none());
        assert!(parse_ready("ready 1 0g").is_none());
        assert_eq!(unhex("0A0b"), Some(vec![0x0a, 0x0b]));
        assert_eq!(unhex("abc"), None);
        let line = "4242 (tel (odd) name) S 1 2 3 4 5 6 7 8 9 10 120 30 0 0 20 0 9 0 7777 0 0";
        assert_eq!(stat_ticks(line), Some(150));
        let status = "Name:\tx\nVmRSS:\t  1024 kB\nThreads:\t9\n";
        assert_eq!(kv_field(status, "VmRSS:"), Some(1024));
        assert_eq!(kv_field(status, "Threads:"), Some(9));
        let ss =
            "version 15\ntimestamp 9\ncpu0 0 0 0 0 0 0 1500000000 7 3\ncpu1 0 0 0 0 0 0 500 7 3\n";
        assert_eq!(parse_schedstat_ns(ss), Some(1_500_000_500));
        assert_eq!(
            parse_schedstat_ns("version 99\ncpu0 0 0 0 0 0 0 1 1 1\n"),
            None
        );
        let snmp = "Ip: Forwarding\nIp: 1\nUdp: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors\n\
                    Udp: 10 0 3 9 7 2\nUdpLite: InDatagrams\nUdpLite: 0\n";
        assert_eq!(parse_udp_errors(snmp), Some((7, 2)));
        assert_eq!(parse_udp_errors("Udp: InDatagrams\nUdp: 1\n"), None);
        let udp = "   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode \
                   ref pointer drops\n\
                   1: 0100007F:1F90 00000000:0000 07 0:0 00:0 0 1000 0 1 2 0 5\n\
                   2: 0100007F:1F91 00000000:0000 07 0:0 00:0 0 1000 0 1 2 0 7\n\
                   3: 0B02000A:1F90 00000000:0000 07 0:0 00:0 0 1000 0 1 2 0 100\n";
        // 0x1F90 = 8080 on 127.0.0.1 only; the same port on another address is not ours
        assert_eq!(parse_udp_drops(udp, &[8080]), 5);
        assert_eq!(parse_udp_drops(udp, &[8080, 8081]), 12);
        assert_eq!(parse_udp_drops(udp, &[9]), 0);
        assert!((cores(400, 4.0) - 1.0).abs() < 1e-9);
        assert_eq!(cores(10, 0.0), 0.0);
        // the frame the server fans out is at the 1,100-byte limit
        let f = nvtf(3).encode_with_limit(NVTF_LIMIT).unwrap();
        assert!(
            f.len() <= NVTF_LIMIT && f.len() > NVTF_LIMIT - 64,
            "{}",
            f.len()
        );
        assert_eq!(
            Kind::Wt.markers().1,
            "nv-stx-p43-ceiling-ok",
            "P-43 is WebTransport"
        );
        assert_eq!(Kind::Sse.markers().0, "nv-stx-p44-done", "P-44 is SSE");
    }
}
