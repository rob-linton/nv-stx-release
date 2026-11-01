//! WP-M0-14 task 2: single-publisher rack-telemetry prototype in the single-DPU profile (P-20, P-21, P-22 of the
//! WP-M0-14 design note). Test tooling on the pinned stack (SEAM-18 OD-TEL-06 option (B)); run definitions in
//! `tests/benchmarks/m0/telemetry/`. One process, four stages (production keeps them as separate processes):
//!
//! 1. producer threads increment their own cache-line shard with a `Relaxed` `fetch_add` (SEAM-18 INV-TEL-31);
//! 2. a sampler on absolute monotonic deadlines `t_n = t_0 + n × 33,333,333 ns` (SEAM-18 §3.17) builds one
//!    `ProducerBlock` per tick and sends an NVTB batch to the collector, one record per tick, over an `AF_UNIX`
//!    seqpacket connection (SEAM-18 §3.20; SEAM-12 listener 0x00A0 `tel.collector.local`);
//! 3. the collector keeps only sections for admitted namespaces (SEAM-18 INV-TEL-51) and forwards them to the
//!    publisher over a second `AF_UNIX` seqpacket connection (SEAM-12 0x0015 `lb.telemetry.local`). Both listeners
//!    accept a peer only if its `SO_PEERCRED` uid is the probe's own (all roles share one uid here); every record is at
//!    most 64 KiB, refused before the send if larger, and a record the receiver would truncate is counted;
//! 4. the publisher sends one NVTF datagram per tick over WebTransport on 127.0.0.1 to a native subscriber, which
//!    classifies every block against the installed assignment (SEAM-18 INV-TEL-20).
//!
//! Planted faults, each asserted: one foreign-namespace section per second (must be dropped, `reason = scope`, while
//! the admitted section of the same batch counts); one frame with a stale `assignment_generation` (must be
//! `StaleAssignment`); with `--source-hz 1`, a sampler reading a source refreshed once per second (must be flagged
//! `hardware_fields_slower` and never reported as 30 Hz, SEAM-18 INV-TEL-24).
//!
//! `rack_publisher_proto [--seconds S] [--producers N] [--source-hz 1]` prints one JSON line and
//! `nv-stx-proto-done` (exit 0); a failed assertion prints `nv-stx-proto-fail:<what>` (exit 1); a harness failure
//! prints `nv-stx-proto-unhealthy:<reason>` (exit 2, NO DATA). Missed ticks and a low achieved rate are the
//! measurement, never NO DATA (SEAM-01 §3.20).

#![forbid(unsafe_code)]
#![allow(clippy::print_stdout)] // a command-line probe reports its result lines on stdout (SEAM-01 §3.11)

use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use nv_stx_telemetry::live::frames::{
    ClockState, Coverage, Entry, EntryKind, Frame, NvtbFrame, NvtfFrame, ProducerBlock, Section,
    UNCERT_UNQUALIFIED, Unit, nvtb_flags, nvtf_flags,
};
use nv_stx_telemetry::live::freshness::{WallStamp, sample_age_ns};
use nv_stx_telemetry::live::rate::{
    AssignmentView, FrameContext, SampleVerdict, SeenTable, ShardView, classify,
};
use nv_stx_telemetry::live::traffic::{
    ByteBasis, CounterKey, KeyLevel, TrafficClass, TransferPurpose,
};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustix::net::{
    AddressFamily, RecvFlags, SendFlags, SocketAddrUnix, SocketType, accept, bind, connect, listen,
    recv, send, socket, sockopt,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use web_transport_quinn::proto::ConnectRequest;

type Error = Box<dyn std::error::Error + Send + Sync>;

const PERIOD_NS: u64 = 33_333_333; // [ARCH] 30 Hz period (SEAM-18 §3.17)
const SECONDS_CAP: u64 = 300;
const PRODUCERS_CAP: u64 = 64; // WP-M0-14 task 4 (P-40) steps 1, 4, 16, 64
const SHARD_ID: [u8; 16] = [0x5a; 16];
const GENERATION: u64 = 7;
const TOPOLOGY_REVISION: u64 = 3;
const DICTIONARY_REVISION: u64 = 2;
const TENANT: [u8; 16] = [0x01; 16];
const NS_ADMITTED: [u8; 16] = [0x02; 16];
const NS_FOREIGN: [u8; 16] = [0x03; 16];
const PRODUCER_ID: [u8; 16] = [0x09; 16];
const STALE_FRAME_SEQ: u64 = 45; // the one frame sent with assignment_generation - 1
const TICKET: &[u8] = b"nvstx-test-ticket-placeholder";
/// [PROPOSED] SEAM-18 §3.20: one same-card record is at most 64 KiB (split if larger; the prototype's batches are small).
const MAX_MSG: usize = 65_536;
/// The sampler sends every 33 ms, so 5 s of silence on a same-card leg means its peer has stopped.
const LOCAL_WAIT: Duration = Duration::from_secs(5);

/// Facts about the two same-card legs, asserted at the end of the run.
#[derive(Default)]
struct LocalLegs {
    /// Records refused before the send because they exceed `MAX_MSG`.
    oversize: AtomicU64,
    /// Records the receiver saw longer than its buffer (`MSG_TRUNC`).
    truncated: AtomicU64,
    /// Connections refused because the peer's `SO_PEERCRED` uid is not the probe's own.
    peer_refused: AtomicU64,
    /// Records whose send failed or was short (peer gone): counted, never dropped silently.
    send_failed: AtomicU64,
}

/// A listening `AF_UNIX` seqpacket socket at `path`; `accept` on it gives up after `LOCAL_WAIT`.
fn seq_listen(path: &Path) -> Result<OwnedFd, Error> {
    let fd = socket(AddressFamily::UNIX, SocketType::SEQPACKET, None)?;
    bind(&fd, &SocketAddrUnix::new(path)?)?;
    listen(&fd, 4)?;
    sockopt::set_socket_timeout(&fd, sockopt::Timeout::Recv, Some(LOCAL_WAIT))?;
    Ok(fd)
}

/// A connected `AF_UNIX` seqpacket socket to the listener at `path`.
fn seq_dial(path: &Path) -> Result<OwnedFd, Error> {
    let fd = socket(AddressFamily::UNIX, SocketType::SEQPACKET, None)?;
    connect(&fd, &SocketAddrUnix::new(path)?)?;
    Ok(fd)
}

/// Accepts one peer and checks its `SO_PEERCRED` uid (SEAM-12 0x00A0/0x0015: "`SO_PEERCRED` of supervised
/// producers"; here every role runs as the probe's own uid). A refused peer is counted and closed.
fn seq_accept(listener: &OwnedFd, own_uid: u32, legs: &LocalLegs) -> Result<OwnedFd, Error> {
    let fd = accept(listener).map_err(|e| unhealthy(&format!("accept:{e}")))?;
    let cred = sockopt::socket_peercred(&fd).map_err(|e| unhealthy(&format!("peercred:{e}")))?;
    if cred.uid.as_raw() != own_uid {
        legs.peer_refused.fetch_add(1, Ordering::Relaxed);
        return Err(failed("peer-uid"));
    }
    sockopt::set_socket_timeout(&fd, sockopt::Timeout::Recv, Some(LOCAL_WAIT))?;
    Ok(fd)
}

/// Sends one record. A record above `MAX_MSG` is refused before the send and counted, never truncated or split
/// silently; a failed or short send is counted too. Returns whether it was sent.
fn seq_send(fd: impl AsFd, msg: &[u8], legs: &LocalLegs) -> bool {
    if msg.len() > MAX_MSG {
        legs.oversize.fetch_add(1, Ordering::Relaxed);
        return false;
    }
    let sent = send(fd, msg, SendFlags::NOSIGNAL).is_ok_and(|n| n == msg.len());
    if !sent {
        legs.send_failed.fetch_add(1, Ordering::Relaxed);
    }
    sent
}

/// Receives one record into `buf` with `MSG_TRUNC`, so a record longer than `buf` is counted, never read as whole.
/// `Ok(None)` is the end of the leg (the peer closed); `Ok(Some(n))` a record of `n` bytes.
fn seq_recv(
    fd: impl AsFd,
    buf: &mut [u8],
    flags: RecvFlags,
    legs: &LocalLegs,
) -> std::io::Result<Option<usize>> {
    let (n, real) = recv(fd, &mut *buf, flags | RecvFlags::TRUNC)?;
    if n == 0 {
        return Ok(None);
    }
    if real > buf.len() {
        legs.truncated.fetch_add(1, Ordering::Relaxed);
    }
    Ok(Some(n))
}

#[derive(Debug)]
struct Unhealthy(String);
impl std::fmt::Display for Unhealthy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "nv-stx-proto-unhealthy:{}", self.0)
    }
}
impl std::error::Error for Unhealthy {}

#[derive(Debug)]
struct Failed(String);
impl std::fmt::Display for Failed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "nv-stx-proto-fail:{}", self.0)
    }
}
impl std::error::Error for Failed {}

fn unhealthy(r: &str) -> Error {
    Box::new(Unhealthy(r.to_owned()))
}
fn failed(r: &str) -> Error {
    Box::new(Failed(r.to_owned()))
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            println!("{e}");
            if e.downcast_ref::<Unhealthy>().is_some() {
                std::process::ExitCode::from(2)
            } else {
                std::process::ExitCode::FAILURE
            }
        }
    }
}

fn flag(args: &[String], name: &str, default: u64, cap: u64) -> Result<u64, Error> {
    let v = match args.iter().position(|a| a == name) {
        Some(i) => args
            .get(i.saturating_add(1))
            .ok_or_else(|| failed(&format!("{name} needs a value")))?
            .parse::<u64>()
            .map_err(|_| failed(&format!("{name}: not a number")))?,
        None => default,
    };
    if v == 0 || v > cap {
        return Err(failed(&format!("{name} must be 1..={cap}")));
    }
    Ok(v)
}

#[repr(align(64))]
struct Shard(AtomicU64);

/// Wall-clock nanoseconds for the frames' interval and publish stamps. The blocks say `ClockState::Unqualified`, and
/// the stamps are used only to measure interval-end → receipt age inside this one process; nothing is decided from
/// them, so trusted time (SEAM-06) is not involved (same reasoning as `nv-stx-testkit`'s `SystemClock`).
fn wall_ns() -> i64 {
    #[allow(clippy::disallowed_methods)]
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_nanos()).ok())
        .unwrap_or(0)
}

/// Sampler statistics.
#[derive(Default)]
struct SamplerStats {
    ticks: u64,
    missed_ticks: u64,
    changed: u64,
    late_ns: Vec<u64>,
}

fn pct(sorted: &[u64], p: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let i = sorted.len().saturating_sub(1).saturating_mul(p) / 100;
    sorted.get(i).copied().unwrap_or(0)
}

fn run() -> Result<(), Error> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let seconds = flag(&args, "--seconds", 20, SECONDS_CAP)?;
    if seconds < 3 {
        // the planted stale frame is frame 45 (about 1.5 s in): shorter runs could never meet that assertion
        return Err(failed("--seconds must be 3..=300"));
    }
    let producers = flag(&args, "--producers", 2, PRODUCERS_CAP)?;
    let slow_source = match args.iter().position(|a| a == "--source-hz") {
        Some(i) => match args.get(i.saturating_add(1)).map(String::as_str) {
            Some("1") => true,
            Some("30") => false,
            _ => return Err(failed("--source-hz must be 1 or 30")),
        },
        None => false,
    };

    let dir =
        std::env::temp_dir().join(format!("nvstx-proto-{}-{}", std::process::id(), wall_ns()));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(|e| unhealthy(&format!("tempdir:{e}")))?;
    let result = stages(&dir, seconds, producers, slow_source);
    let _ = std::fs::remove_dir_all(&dir);
    result
}

fn stages(dir: &Path, seconds: u64, producers: u64, slow_source: bool) -> Result<(), Error> {
    let stop = Arc::new(AtomicBool::new(false));
    // 1. producers
    let shards: Arc<Vec<Shard>> =
        Arc::new((0..producers).map(|_| Shard(AtomicU64::new(0))).collect());
    let mut workers = Vec::new();
    for i in 0..producers {
        let (shards, stop) = (Arc::clone(&shards), Arc::clone(&stop));
        workers.push(named(&format!("tel-prod-{i}"), move || {
            let idx = usize::try_from(i).unwrap_or(0);
            while !stop.load(Ordering::Relaxed) {
                // SEAM-18 INV-TEL-31: one Relaxed fetch_add on the producer's own shard per synthetic I/O; no lock,
                // allocation or message on this path.
                if let Some(s) = shards.get(idx) {
                    s.0.fetch_add(4_096, Ordering::Relaxed);
                }
                std::thread::sleep(Duration::from_micros(100));
            }
        })?);
    }
    // the planted slow source: a snapshot of the shards refreshed once per second
    let snapshot = Arc::new(AtomicU64::new(0));
    if slow_source {
        let (shards, snapshot, stop) = (
            Arc::clone(&shards),
            Arc::clone(&snapshot),
            Arc::clone(&stop),
        );
        workers.push(named("tel-slowsrc", move || {
            while !stop.load(Ordering::Relaxed) {
                let sum = shards
                    .iter()
                    .fold(0u64, |a, s| a.wrapping_add(s.0.load(Ordering::Relaxed)));
                snapshot.store(sum, Ordering::Relaxed);
                std::thread::sleep(Duration::from_secs(1));
            }
        })?);
    }

    // sockets: both same-card legs are AF_UNIX seqpacket (SEAM-18 §3.20; SEAM-12 0x00A0, 0x0015). Both listeners
    // exist before any role dials, so no dial races a bind.
    let collector_path = dir.join("collector.sock");
    let publisher_path = dir.join("publisher.sock");
    let collector_listener =
        seq_listen(&collector_path).map_err(|e| unhealthy(&format!("collector-listen:{e}")))?;
    let publisher_listener =
        seq_listen(&publisher_path).map_err(|e| unhealthy(&format!("publisher-listen:{e}")))?;
    // the probe's scratch directory is created by this process, so its owner is the probe's own uid
    let own_uid = std::fs::metadata(dir)
        .map_err(|e| unhealthy(&format!("own-uid:{e}")))?
        .uid();
    let legs = Arc::new(LocalLegs::default());

    // 3. collector: dials the publisher first, then accepts the sampler
    let accepted_sections = Arc::new(AtomicU64::new(0));
    let dropped_scope = Arc::new(AtomicU64::new(0));
    let collector = {
        let (acc, drop_s) = (Arc::clone(&accepted_sections), Arc::clone(&dropped_scope));
        let (to, legs) = (publisher_path.clone(), Arc::clone(&legs));
        named("tel-collector", move || {
            collector_loop(&collector_listener, &to, own_uid, &acc, &drop_s, &legs)
        })?
    };
    // the publisher's end of the collector -> publisher leg; the transport is read back from the socket, so the
    // report states what was actually used, never a constant
    let publisher_conn = seq_accept(&publisher_listener, own_uid, &legs)?;
    let transport = match sockopt::socket_type(&publisher_conn) {
        Ok(t) if t == SocketType::SEQPACKET => "af_unix_seqpacket",
        Ok(_) => "af_unix_other",
        Err(_) => "unknown",
    };

    // 2. sampler
    let sampler = {
        let (shards, snapshot, stop) = (
            Arc::clone(&shards),
            Arc::clone(&snapshot),
            Arc::clone(&stop),
        );
        let (to, legs) = (collector_path.clone(), Arc::clone(&legs));
        named("tel-sampler", move || {
            sampler_loop(&shards, &snapshot, slow_source, seconds, &to, &stop, &legs)
        })?
    };

    // 4. publisher + subscriber on their own named thread, so their CPU is attributable (P-40). The runtime is
    // built inside it, so the publisher's non-Send state never crosses threads.
    let wire_legs = Arc::clone(&legs);
    let wire_thread = named("tel-wire", move || -> Result<WireStats, Error> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        rt.block_on(publish_and_subscribe(publisher_conn, seconds, &wire_legs))
    })?;
    let wire = wire_thread.join().map_err(|_| unhealthy("wire-thread"))?;
    stop.store(true, Ordering::Relaxed);
    let stats = sampler.join().map_err(|_| unhealthy("sampler-thread"))??;
    collector
        .join()
        .map_err(|_| unhealthy("collector-thread"))??;
    for w in workers {
        let _ = w.join();
    }
    let wire = wire?;
    report(
        &stats,
        &wire,
        &accepted_sections,
        &dropped_scope,
        slow_source,
        transport,
        &legs,
    )
}

/// Spawns a thread with a name (`tel-*`) so per-stage CPU can be read from `/proc/<pid>/task/*/comm` (P-40).
fn named<T: Send + 'static>(
    name: &str,
    f: impl FnOnce() -> T + Send + 'static,
) -> Result<std::thread::JoinHandle<T>, Error> {
    std::thread::Builder::new()
        .name(name.to_owned())
        .spawn(f)
        .map_err(|e| unhealthy(&format!("thread-spawn:{e}")))
}

fn read_source(shards: &[Shard], snapshot: &AtomicU64, slow: bool) -> u64 {
    if slow {
        snapshot.load(Ordering::Relaxed)
    } else {
        shards
            .iter()
            .fold(0u64, |a, s| a.wrapping_add(s.0.load(Ordering::Relaxed)))
    }
}

fn block(
    seq: u64,
    start: u64,
    end: u64,
    interval_us: u32,
    missed: u8,
    t_end: i64,
) -> ProducerBlock {
    let key = CounterKey {
        src_ix: 0,
        dst_ix: 1,
        class: TrafficClass::UploadRelay,
        purpose: TransferPurpose::Foreground,
        transport: 0,
        basis: ByteBasis::Payload,
        level: KeyLevel::NodeEdge,
    };
    ProducerBlock {
        producer_id: PRODUCER_ID,
        boot_seq: 1,
        boot_nonce: 0x5eed,
        sample_seq: seq,
        interval_start_wall_ns: t_end.saturating_sub(i64::from(interval_us).saturating_mul(1_000)),
        interval_end_wall_ns: t_end,
        interval_len_us: interval_us,
        // no SEAM-06 evaluator in the prototype: the clock is reported as found, unqualified with no stated
        // uncertainty (P-42; fsp01 boots unqualified, SEAM-06 CT-LK-26)
        clock_uncert_us: UNCERT_UNQUALIFIED,
        coverage: Coverage::Complete,
        clock_state: ClockState::Unqualified,
        flags: 0,
        missed_ticks: missed,
        entries: vec![Entry {
            key,
            kind: EntryKind::CounterPair,
            unit: Unit::Bytes,
            aux: 0,
            v1: end,
            v2: start,
        }],
    }
}

fn sampler_loop(
    shards: &[Shard],
    snapshot: &AtomicU64,
    slow: bool,
    seconds: u64,
    to: &Path,
    stop: &AtomicBool,
    legs: &LocalLegs,
) -> Result<SamplerStats, Error> {
    let sock = seq_dial(to).map_err(|e| unhealthy(&format!("sampler-dial:{e}")))?;
    let mut st = SamplerStats::default();
    let t0 = Instant::now() + Duration::from_millis(200);
    let total = seconds.saturating_mul(30);
    let mut n: u64 = 0;
    let mut prev_val = read_source(shards, snapshot, slow);
    let mut prev_at = t0;
    while n < total && !stop.load(Ordering::Relaxed) {
        n = n.saturating_add(1);
        let deadline = t0 + Duration::from_nanos(n.saturating_mul(PERIOD_NS));
        let now = Instant::now();
        if deadline > now {
            std::thread::sleep(deadline.saturating_duration_since(now));
        }
        let actual = Instant::now();
        let late = u64::try_from(actual.saturating_duration_since(deadline).as_nanos())
            .unwrap_or(u64::MAX);
        // a whole period late means the ticks in between were missed: skip ahead, never back-fill (INV-TEL-24)
        let skip = late / PERIOD_NS;
        let missed = u8::try_from(skip).unwrap_or(u8::MAX);
        n = n.saturating_add(skip);
        st.missed_ticks = st.missed_ticks.saturating_add(skip);
        st.late_ns.push(late);
        st.ticks = st.ticks.saturating_add(1);
        let val = read_source(shards, snapshot, slow);
        if val != prev_val {
            st.changed = st.changed.saturating_add(1);
        }
        let interval_us = u32::try_from(actual.saturating_duration_since(prev_at).as_micros())
            .unwrap_or(u32::MAX);
        let b = block(n, prev_val, val, interval_us, missed, wall_ns());
        let mut sections = vec![Section {
            tenant_id: TENANT,
            namespace_id: NS_ADMITTED,
            blocks: vec![b.clone()],
        }];
        if n.is_multiple_of(30) {
            // planted: a section for a namespace the collector does not admit (P-21)
            sections.push(Section {
                tenant_id: TENANT,
                namespace_id: NS_FOREIGN,
                blocks: vec![b],
            });
        }
        let batch = NvtbFrame {
            flags: nvtb_flags::LAST_SUBSET,
            collector_id: [0x0c; 16],
            boot_seq: 1,
            boot_nonce: 0x5eed,
            batch_seq: n,
            shard_id: SHARD_ID,
            assignment_generation: GENERATION,
            topology_revision: TOPOLOGY_REVISION,
            tick_wall_ns: wall_ns(),
            subset_index: 0,
            subset_count: 1,
            sections,
        };
        let bytes = batch
            .encode()
            .map_err(|e| failed(&format!("nvtb-encode:{e:?}")))?;
        // one NVTB batch is one seqpacket record (SEAM-18 §3.20: one message per process per tick)
        let _ = seq_send(&sock, &bytes, legs);
        prev_val = val;
        prev_at = actual;
    }
    drop(sock); // end of run: the collector reads end of stream
    Ok(st)
}

fn collector_loop(
    listener: &OwnedFd,
    to: &Path,
    own_uid: u32,
    accepted: &AtomicU64,
    dropped: &AtomicU64,
    legs: &LocalLegs,
) -> Result<(), Error> {
    // the publisher leg first, so the publisher's accept never waits on the sampler
    let out = seq_dial(to).map_err(|e| unhealthy(&format!("collector-dial:{e}")))?;
    let sampler = seq_accept(listener, own_uid, legs)?;
    let mut buf = vec![0u8; MAX_MSG];
    // a timeout or error ends the leg like end of stream; dropping `out` then ends the publisher's leg
    while let Ok(Some(n)) = seq_recv(&sampler, &mut buf, RecvFlags::empty(), legs) {
        let Some(msg) = buf.get(..n) else { break };
        let Ok(Frame::Nvtb(mut batch)) = Frame::decode(msg) else {
            continue;
        };
        // SEAM-18 INV-TEL-51: a section counts only for a namespace the sender's admission covers.
        batch.sections.retain(|s| {
            let ok = s.tenant_id == TENANT && s.namespace_id == NS_ADMITTED;
            if ok {
                accepted.fetch_add(1, Ordering::Relaxed);
            } else {
                dropped.fetch_add(1, Ordering::Relaxed); // reason = scope
            }
            ok
        });
        if let Ok(bytes) = batch.encode() {
            let _ = seq_send(&out, &bytes, legs);
        }
    }
    Ok(())
}

#[derive(Default)]
struct WireStats {
    frames_sent: u64,
    bytes_sent: u64,
    received: u64,
    accepted: u64,
    stale_rejected: u64,
    other_rejected: u64,
    age_ns: Vec<u64>,
    per_second: Vec<u64>,
    /// Client ages computed by the product rule (`freshness::sample_age_ns`): known needs two qualified clocks.
    client_age_known: u64,
    client_age_unknown: u64,
    /// Accepted blocks not stamped `Unqualified` with `UNCERT_UNQUALIFIED` (must stay 0: no evaluator here).
    clock_stamp_other: u64,
}

fn tls_material() -> Result<(CertificateDer<'static>, PrivatePkcs8KeyDer<'static>), Error> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let cert = rcgen::CertificateParams::new(vec!["localhost".to_owned()])?.self_signed(&key)?;
    Ok((
        cert.der().clone(),
        PrivatePkcs8KeyDer::from(key.serialize_der()),
    ))
}

async fn publish_and_subscribe(
    publisher_conn: OwnedFd,
    seconds: u64,
    legs: &LocalLegs,
) -> Result<WireStats, Error> {
    let (cert, key) = tls_material()?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut stls = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], PrivateKeyDer::Pkcs8(key))?;
    stls.alpn_protocols = vec![b"h3".to_vec()];
    stls.max_early_data_size = 0; // SEAM-12 INV-NET-06: no 0-RTT on any listener, QUIC included
    let loopback: std::net::SocketAddr = "127.0.0.1:0".parse()?; // SEAM-12 INV-NET-01: loopback only
    let server = quinn::Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(stls)?)),
        loopback,
    )?;
    let addr = server.local_addr()?;
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert)?;
    let mut ctls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    ctls.alpn_protocols = vec![b"h3".to_vec()];
    let mut client = quinn::Endpoint::client(loopback)?;
    client.set_default_client_config(quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(ctls)?,
    )));

    let server_side = async {
        let incoming = server
            .accept()
            .await
            .ok_or_else(|| unhealthy("endpoint-closed"))?;
        let conn = incoming.await?;
        let session = web_transport_quinn::Request::accept(conn)
            .await?
            .ok()
            .await?;
        let (mut s, mut r) = session.accept_bi().await?;
        if r.read_to_end(4_096).await? != TICKET {
            return Err(failed("ticket"));
        }
        s.write_all(b"ok").await?;
        s.finish()?;
        Ok::<_, Error>(session)
    };
    let client_side = async {
        let conn = client.connect(addr, "localhost")?.await?;
        let url: url::Url = "https://localhost/v1/telemetry/racks/fast".parse()?;
        let session = web_transport_quinn::Session::connect(conn, ConnectRequest::new(url)).await?;
        // SEAM-12 OD-NET-22: default (a), the ticket is the first message on the first bidirectional stream.
        let (mut s, mut r) = session.open_bi().await?;
        s.write_all(TICKET).await?;
        s.finish()?;
        r.read_to_end(16).await?;
        Ok::<_, Error>(session)
    };
    let (srv, cli) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(server_side, client_side)
    })
    .await
    .map_err(|_| unhealthy("no-subscriber-session"))?;
    let (srv, cli) = (
        srv.map_err(|e| unhealthy(&format!("session:{e}")))?,
        cli.map_err(|e| unhealthy(&format!("session:{e}")))?,
    );

    // the collector -> publisher seqpacket leg, read without blocking the runtime (no extra thread hop on the
    // measured path). tokio has no seqpacket type and its safe `AsyncFd` constructor is gone (tokio #8587), so the fd
    // is registered through `UnixStream::from_std` and used only for `readable()` + `try_io`: every read is the raw
    // seqpacket `recv` with MSG_TRUNC, never a stream read.
    let publisher_conn = std::os::unix::net::UnixStream::from(publisher_conn);
    publisher_conn.set_nonblocking(true)?;
    let publisher_conn = tokio::net::UnixStream::from_std(publisher_conn)?;
    let stats = std::cell::RefCell::new(WireStats::default());
    let publisher = async {
        let mut buf = vec![0u8; MAX_MSG];
        let mut seq: u64 = 0;
        loop {
            publisher_conn.readable().await?;
            let got = publisher_conn.try_io(tokio::io::Interest::READABLE, || {
                seq_recv(&publisher_conn, &mut buf, RecvFlags::DONTWAIT, legs)
            });
            let n = match got {
                Ok(Some(n)) => n,
                Ok(None) => break, // end of stream: the collector closed its leg
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(e) => return Err::<(), Error>(e.into()),
            };
            let Some(msg) = buf.get(..n) else { break };
            let Ok(Frame::Nvtb(batch)) = Frame::decode(msg) else {
                continue;
            };
            let blocks: Vec<ProducerBlock> =
                batch.sections.into_iter().flat_map(|s| s.blocks).collect();
            if blocks.is_empty() {
                continue;
            }
            seq = seq.saturating_add(1);
            let generation = if seq == STALE_FRAME_SEQ {
                GENERATION.saturating_sub(1)
            } else {
                GENERATION
            };
            let frame = NvtfFrame {
                flags: nvtf_flags::LAST_SUBSET,
                view_id: 1,
                publisher_id: [0x0b; 16],
                publisher_boot_seq: 1,
                publisher_boot_nonce: 0x5eed,
                frame_seq: seq,
                shard_id: SHARD_ID,
                assignment_generation: generation,
                topology_revision: TOPOLOGY_REVISION,
                dictionary_revision: DICTIONARY_REVISION,
                reporting_rack_ix: 0,
                subset_index: 0,
                subset_count: 1,
                publish_wall_ns: wall_ns(),
                publish_clock_uncert_us: UNCERT_UNQUALIFIED,
                pub_rate_chz: 3_000,
                blocks,
            };
            let bytes = frame
                .encode_with_limit(1_100)
                .map_err(|e| failed(&format!("nvtf-encode:{e:?}")))?;
            let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
            if srv.send_datagram(Bytes::from(bytes)).is_ok() {
                let mut s = stats.borrow_mut();
                s.frames_sent = s.frames_sent.saturating_add(1);
                s.bytes_sent = s.bytes_sent.saturating_add(len);
            }
        }
        tokio::time::sleep(Duration::from_millis(500)).await; // let the last datagrams arrive
        Ok::<_, Error>(())
    };
    let subscriber = async {
        let mut installed = AssignmentView {
            topology_revision: TOPOLOGY_REVISION,
            dictionary_revision: DICTIONARY_REVISION,
            ..AssignmentView::default()
        };
        installed.shards.insert(
            SHARD_ID,
            ShardView {
                installed_generation: GENERATION,
                producers: [PRODUCER_ID].into_iter().collect(),
            },
        );
        let mut seen = SeenTable::default();
        let start = Instant::now();
        while let Ok(d) = cli.read_datagram().await {
            let Ok(Frame::Nvtf(f)) = Frame::decode(&d) else {
                continue;
            };
            let now_wall = wall_ns();
            let sec = usize::try_from(start.elapsed().as_secs()).unwrap_or(usize::MAX);
            let ctx = FrameContext::from(&f);
            let mut s = stats.borrow_mut();
            s.received = s.received.saturating_add(1);
            if s.per_second.len() <= sec && sec < 10_000 {
                s.per_second.resize(sec.saturating_add(1), 0);
            }
            if let Some(c) = s.per_second.get_mut(sec) {
                *c = c.saturating_add(1);
            }
            for b in &f.blocks {
                match classify(&installed, &seen, &ctx, b) {
                    SampleVerdict::Accept => {
                        s.accepted = s.accepted.saturating_add(1);
                        seen.record(b);
                        let age = now_wall.saturating_sub(b.interval_end_wall_ns);
                        s.age_ns.push(u64::try_from(age).unwrap_or(0));
                        // the product rule (SEAM-18 §3.24): a client age needs two qualified clocks. This prototype
                        // has no SEAM-06 evaluator, so its receipt clock is unqualified and every age is unknown;
                        // `age_ns` above is the probe's same-host measurement, not a client age (P-42)
                        let receipt = WallStamp {
                            wall_ns: now_wall,
                            clock_state: ClockState::Unqualified,
                            uncert_us: UNCERT_UNQUALIFIED,
                        };
                        match sample_age_ns(WallStamp::of_block(b), receipt) {
                            Some(_) => s.client_age_known = s.client_age_known.saturating_add(1),
                            None => {
                                s.client_age_unknown = s.client_age_unknown.saturating_add(1);
                            }
                        }
                        let stamped_unqualified = b.clock_state == ClockState::Unqualified
                            && b.clock_uncert_us == UNCERT_UNQUALIFIED;
                        if !stamped_unqualified {
                            s.clock_stamp_other = s.clock_stamp_other.saturating_add(1);
                        }
                    }
                    SampleVerdict::StaleAssignment => {
                        s.stale_rejected = s.stale_rejected.saturating_add(1)
                    }
                    _ => s.other_rejected = s.other_rejected.saturating_add(1),
                }
            }
        }
    };
    let bound = Duration::from_secs(seconds.saturating_add(15));
    let _ = tokio::time::timeout(bound, async {
        tokio::select! {
            r = publisher => r,
            () = subscriber => Ok(()),
        }
    })
    .await;
    srv.close(0, b"done");
    cli.close(0, b"done");
    server.wait_idle().await;
    Ok(stats.into_inner())
}

fn proc_usage() -> Result<(u64, u64, u64), Error> {
    let stat =
        std::fs::read_to_string("/proc/self/stat").map_err(|e| unhealthy(&format!("proc:{e}")))?;
    let after = stat
        .rsplit_once(')')
        .map(|(_, r)| r)
        .ok_or_else(|| unhealthy("proc-stat"))?;
    let f: Vec<&str> = after.split_whitespace().collect();
    // fields after the comm: state is index 0, utime is field 14 overall (index 11), stime index 12
    let utime = f
        .get(11)
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| unhealthy("proc-utime"))?;
    let stime = f
        .get(12)
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| unhealthy("proc-stime"))?;
    let statm =
        std::fs::read_to_string("/proc/self/statm").map_err(|e| unhealthy(&format!("proc:{e}")))?;
    let rss_pages = statm
        .split_whitespace()
        .nth(1)
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| unhealthy("proc-statm"))?;
    Ok((utime, stime, rss_pages))
}

fn report(
    st: &SamplerStats,
    w: &WireStats,
    accepted_sections: &AtomicU64,
    dropped_scope: &AtomicU64,
    slow_source: bool,
    transport: &str,
    legs: &LocalLegs,
) -> Result<(), Error> {
    let (utime, stime, rss_pages) = proc_usage()?;
    let (oversize, truncated, peer_refused, send_failed) = (
        legs.oversize.load(Ordering::Relaxed),
        legs.truncated.load(Ordering::Relaxed),
        legs.peer_refused.load(Ordering::Relaxed),
        legs.send_failed.load(Ordering::Relaxed),
    );
    let mut late = st.late_ns.clone();
    late.sort_unstable();
    let mut age = w.age_ns.clone();
    age.sort_unstable();
    // full seconds only (the first and last are partial)
    let full: Vec<u64> = w
        .per_second
        .iter()
        .skip(1)
        .take(w.per_second.len().saturating_sub(2))
        .copied()
        .collect();
    let min_hz = full.iter().copied().min().unwrap_or(0);
    let mean_hz_x100 = if full.is_empty() {
        0
    } else {
        full.iter().sum::<u64>().saturating_mul(100) / u64::try_from(full.len()).unwrap_or(1)
    };
    let changed_ratio_x1000 = st
        .changed
        .saturating_mul(1_000)
        .checked_div(st.ticks)
        .unwrap_or(0);
    // SEAM-18 INV-TEL-24: a source that does not change at the advertised cadence is labelled, never shown as 30 Hz
    let hardware_fields_slower = changed_ratio_x1000 < 500;
    let acc = accepted_sections.load(Ordering::Relaxed);
    let drop_s = dropped_scope.load(Ordering::Relaxed);
    println!(
        "{{\"source\":\"{}\",\"ticks\":{},\"missed_ticks\":{},\"late_ns\":{{\"p50\":{},\"p95\":{},\"p99\":{},\"max\":{}}},\
         \"changed_ratio_x1000\":{changed_ratio_x1000},\"hardware_fields_slower\":{hardware_fields_slower},\
         \"local\":{{\"transport\":\"{transport}\",\"oversize\":{oversize},\"truncated\":{truncated},\
         \"peer_refused\":{peer_refused},\"send_failed\":{send_failed}}},\
         \"collector\":{{\"accepted_sections\":{acc},\"dropped_scope\":{drop_s}}},\
         \"publisher\":{{\"frames\":{},\"bytes\":{}}},\
         \"subscriber\":{{\"received\":{},\"accepted\":{},\"stale_rejected\":{},\"other_rejected\":{},\
         \"achieved_hz_min\":{min_hz},\"achieved_hz_mean_x100\":{mean_hz_x100},\
         \"age_ns\":{{\"p50\":{},\"p95\":{},\"p99\":{},\"max\":{}}},\
         \"client_age\":{{\"known\":{},\"unknown\":{}}},\"clock_stamp_other\":{}}},\
         \"process\":{{\"utime_ticks\":{utime},\"stime_ticks\":{stime},\"rss_pages\":{rss_pages}}}}}",
        if slow_source {
            "planted-1hz"
        } else {
            "genuine"
        },
        st.ticks,
        st.missed_ticks,
        pct(&late, 50),
        pct(&late, 95),
        pct(&late, 99),
        late.last().copied().unwrap_or(0),
        w.frames_sent,
        w.bytes_sent,
        w.received,
        w.accepted,
        w.stale_rejected,
        w.other_rejected,
        pct(&age, 50),
        pct(&age, 95),
        pct(&age, 99),
        age.last().copied().unwrap_or(0),
        w.client_age_known,
        w.client_age_unknown,
        w.clock_stamp_other,
    );
    // the same-card legs ran on seqpacket (SEAM-18 §3.20; SEAM-12 0x00A0, 0x0015), every record fit, none was cut and
    // every peer was the probe's own uid
    if transport != "af_unix_seqpacket" {
        return Err(failed("local-transport-not-seqpacket"));
    }
    if oversize != 0 || truncated != 0 {
        return Err(failed("local-record-size"));
    }
    if send_failed != 0 {
        return Err(failed("local-send-failed"));
    }
    if peer_refused != 0 {
        return Err(failed("local-peer-refused"));
    }
    // P-42: frames say `Unqualified` with no stated uncertainty, and the product rule gives no client age from them
    if w.clock_stamp_other != 0 {
        return Err(failed("clock-stamp"));
    }
    if w.client_age_known != 0 {
        return Err(failed("client-age-from-unqualified-clock"));
    }
    if w.client_age_unknown > 0 && w.client_age_unknown == w.accepted {
        println!("nv-stx-proto-clock:unqualified-age-unknown");
    }
    if hardware_fields_slower {
        // a literal marker the run plan can assert (the JSON value above is formatted at run time)
        println!("nv-stx-proto-flag:hardware_fields_slower");
    }
    if slow_source && !hardware_fields_slower {
        return Err(failed("planted-1hz-source-not-flagged"));
    }
    if !slow_source && hardware_fields_slower {
        return Err(failed("genuine-source-flagged-slower"));
    }
    if !slow_source && mean_hz_x100 < 2_900 {
        return Err(failed("achieved-rate-below-29hz"));
    }
    if drop_s == 0 || acc == 0 {
        return Err(failed("scope-filter"));
    }
    if w.stale_rejected != 1 || w.accepted == 0 {
        return Err(failed("stale-assignment"));
    }
    println!("nv-stx-proto-done");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::net::{SocketFlags, socketpair};

    fn pair() -> (OwnedFd, OwnedFd) {
        socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .expect("seqpacket socketpair")
    }

    #[test]
    fn seqpacket_keeps_message_boundaries() {
        let (a, b) = pair();
        let legs = LocalLegs::default();
        assert!(seq_send(&a, &[1u8; 100], &legs));
        assert!(seq_send(&a, &[2u8; 7], &legs));
        let mut buf = vec![0u8; MAX_MSG];
        // two sends arrive as exactly two records of their own sizes, never merged or split
        let n1 = seq_recv(&b, &mut buf, RecvFlags::empty(), &legs).expect("recv 1");
        assert_eq!(n1, Some(100));
        assert!(buf.iter().take(100).all(|x| *x == 1));
        let n2 = seq_recv(&b, &mut buf, RecvFlags::empty(), &legs).expect("recv 2");
        assert_eq!(n2, Some(7));
        assert!(buf.iter().take(7).all(|x| *x == 2));
        drop(a);
        // the peer closing its end is end of stream, never an empty record
        assert_eq!(
            seq_recv(&b, &mut buf, RecvFlags::empty(), &legs).expect("eof"),
            None
        );
        assert_eq!(legs.truncated.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn oversize_record_is_refused_before_the_send_and_a_cut_record_is_counted() {
        let (a, b) = pair();
        let legs = LocalLegs::default();
        // one byte over the limit is refused and counted; the limit itself is sent
        assert!(!seq_send(&a, &vec![0u8; MAX_MSG + 1], &legs));
        assert_eq!(legs.oversize.load(Ordering::Relaxed), 1);
        assert!(seq_send(&a, &vec![0u8; MAX_MSG], &legs));
        let mut buf = vec![0u8; MAX_MSG];
        assert_eq!(
            seq_recv(&b, &mut buf, RecvFlags::empty(), &legs).expect("recv"),
            Some(MAX_MSG)
        );
        // a record longer than the receiver's buffer is counted as truncated, never read as whole
        assert!(seq_send(&a, &[3u8; 64], &legs));
        let mut small = vec![0u8; 16];
        assert_eq!(
            seq_recv(&b, &mut small, RecvFlags::empty(), &legs).expect("recv"),
            Some(16)
        );
        assert_eq!(legs.truncated.load(Ordering::Relaxed), 1);
        // a send to a closed peer is counted, never dropped silently
        drop(b);
        assert!(!seq_send(&a, &[4u8; 8], &legs));
        assert_eq!(legs.send_failed.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn seq_accept_refuses_a_peer_under_another_uid_and_admits_the_own_uid() {
        let dir =
            std::env::temp_dir().join(format!("nvstx-accept-{}-{}", std::process::id(), wall_ns()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .expect("mkdir");
        let own = std::fs::metadata(&dir).expect("stat").uid();
        let path = dir.join("l.sock");
        let listener = seq_listen(&path).expect("listen");
        let legs = LocalLegs::default();
        // DENY: the listener expects another uid, so this process's peer is refused and counted
        let _c1 = seq_dial(&path).expect("dial 1");
        let denied = seq_accept(&listener, own.wrapping_add(1), &legs);
        assert!(denied.is_err());
        assert_eq!(legs.peer_refused.load(Ordering::Relaxed), 1);
        // PRESERVE: the probe's own uid is admitted and the connection carries a record
        let c2 = seq_dial(&path).expect("dial 2");
        let admitted = seq_accept(&listener, own, &legs).expect("own uid admitted");
        assert!(seq_send(&c2, b"nvtb", &legs));
        let mut buf = vec![0u8; MAX_MSG];
        assert_eq!(
            seq_recv(&admitted, &mut buf, RecvFlags::empty(), &legs).expect("recv"),
            Some(4)
        );
        assert_eq!(legs.peer_refused.load(Ordering::Relaxed), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn peer_credentials_are_the_probes_own_uid() {
        let (a, _b) = pair();
        let dir = std::env::temp_dir();
        // the oracle is the uid of a directory this process creates, as `stages` uses
        let probe = dir.join(format!("nvstx-peercred-{}", std::process::id()));
        std::fs::create_dir(&probe).expect("mkdir");
        let own = std::fs::metadata(&probe).expect("stat").uid();
        std::fs::remove_dir(&probe).expect("rmdir");
        let cred = sockopt::socket_peercred(&a).expect("SO_PEERCRED");
        assert_eq!(cred.uid.as_raw(), own);
        assert_eq!(
            sockopt::socket_type(&a).expect("SO_TYPE"),
            SocketType::SEQPACKET
        );
    }
}
