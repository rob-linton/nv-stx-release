//! WP-M0-14 task 2a: reliable 1 Hz baseline prototype (P-23 of the WP-M0-14 design note). Test tooling, like the
//! task 2 publisher (`rack_publisher_proto.rs`); run definitions in `tests/benchmarks/m0/telemetry/`. One process,
//! named threads per role so CPU is reported apart (production keeps these as separate processes):
//!
//! 1. `col-*`: two collector stand-ins send one NVTC checkpoint per second on absolute monotonic deadlines
//!    `t0 + k s` over TLS 1.3 mTLS on 127.0.0.1 (ALPN `nvtel-ckpt/1`, u32 big-endian length prefix, SEAM-18 §3.20)
//!    and wait for the NVTA acknowledgement;
//! 2. `bl-*`: the baseline stand-in checks each frame's collector against its TLS identity, closes interval `k` at
//!    `t0 + k s + 400 ms` (SEAM-18 §3.21), keeps a replay ring per namespace scope (60 s and 4 MiB by default) and
//!    serves `GET /v1/namespaces/{ns}/observability/racks/{snapshot,stream}` (snapshot JSON and Server-Sent Events)
//!    over TLS 1.3 mTLS, the scope taken from the client certificate only;
//! 3. `sub-*` and the main thread: native subscribers that check every view against a deterministic oracle and run
//!    the cursor script: a current cursor resumes without a gap; mismatched, forged, expired and replaced-baseline
//!    cursors yield `reset` with `snapshot_required`, and a snapshot then resumes without a gap.
//!
//! Planted faults, each asserted: collector 2 sends checkpoint 4 after its deadline (listed `missing`, then repaired
//! cumulative state, never relabelled current); collector 2 skips checkpoint 8; collector 1 sends one frame claiming
//! collector 2's identity (rejected, no state change); a subscriber certificate on the checkpoint listener and a
//! collector certificate on the management listener (both refused).
//!
//! `baseline_proto [--seconds S] [--ring-seconds R] [--ring-bytes B] [--beside ./rack_publisher_proto]` prints one
//! JSON line and `nv-stx-baseline-done` (exit 0); a failed assertion prints `nv-stx-baseline-fail:<what>` (exit 1);
//! a harness failure prints `nv-stx-baseline-unhealthy:<reason>` (exit 2, NO DATA). Late closes, slow flushes and
//! unplanted missed deadlines are the measurement, never NO DATA (SEAM-01 §3.20). With `--beside`, the 30 Hz
//! publisher prototype of the same build runs as a child process, so its CPU and memory stay out of `/proc/self`.

#![forbid(unsafe_code)]
#![allow(clippy::print_stdout)] // a command-line probe reports its result lines on stdout (SEAM-01 §3.11)

use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::{digest, hmac, rand};
use nv_stx_telemetry::live::frames::{
    ClockState, Coverage, Entry, EntryKind, NVTC_FLAG_LAST_SUBSET, NvtaFrame, NvtcFrame,
    ProducerBlock, Section, Unit,
};
use nv_stx_telemetry::live::rate::{CounterPoint, RateOutcome, rate};
use nv_stx_telemetry::live::traffic::{
    ByteBasis, CounterKey, KeyLevel, TrafficClass, TransferPurpose,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};
use serde_json::{Value, json};

type Error = Box<dyn std::error::Error + Send + Sync>;

const PERIOD_MS: u64 = 1_000; // [ARCH] one complete update every second (SEAM-18 §3.21)
const CLOSE_AFTER_MS: u64 = 400; // [PROPOSED] collection deadline interval_end + 400 ms (SEAM-18 §3.21)
const LATE_BY_MS: u64 = 700; // the planted late checkpoint misses its 400 ms deadline by 300 ms
const LATE_K: u64 = 4;
const FORGED_K: u64 = 6;
const DROP_K: u64 = 8;
const TENANT: [u8; 16] = [0x01; 16];
const NAMESPACES: [([u8; 16], &str); 2] = [([0x0a; 16], "ns_a"), ([0x0b; 16], "ns_b")];
const COLLECTORS: [[u8; 16]; 2] = [[0xc1; 16], [0xc2; 16]];
const PRODUCERS: u8 = 2; // per collector and namespace section
const MAX_FRAME: usize = 1 << 20;
const HEAD_CAP: usize = 8 * 1024;
const SSE_CAP: usize = 16; // concurrent management connections (snapshot and SSE)
const CKPT_CAP: usize = 4; // concurrent checkpoint connections (two collectors, plus the planted wrong-role one)
const KEEPALIVE: Duration = Duration::from_secs(15); // [PROPOSED] `: ka` every 15 s without events
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const CLIENT_TIMEOUT: Duration = Duration::from_secs(20);
const ALPN_CKPT: &[u8] = b"nvtel-ckpt/1"; // ALPN of listener 0x0004 `cp020.telemetry.checkpoint` (SEAM-12)
const ALPN_MGMT: &[u8] = b"http/1.1";
const SECONDS_MIN: u64 = 25;
const SECONDS_MAX: u64 = 110;
const RING_SECONDS_MIN: u64 = 5;
const RING_SECONDS_MAX: u64 = 60; // [ARCH] replay capped at 60 s (SEAM-18 §3.21)
const RING_BYTES_MIN: u64 = 65_536;
const RING_BYTES_MAX: u64 = 4 * 1024 * 1024; // [PROPOSED] 4 MiB per scope (SEAM-18 §3.21)
const BESIDE: &str = "./rack_publisher_proto";
const BESIDE_GRACE: Duration = Duration::from_secs(30);

#[derive(Debug)]
struct Unhealthy(String);
impl std::fmt::Display for Unhealthy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "nv-stx-baseline-unhealthy:{}", self.0)
    }
}
impl std::error::Error for Unhealthy {}

#[derive(Debug)]
struct Failed(String);
impl std::fmt::Display for Failed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "nv-stx-baseline-fail:{}", self.0)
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

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Wall-clock nanoseconds for the NVTC interval stamps and the snapshot's `generated_at_wall_ns`. The blocks say
/// `ClockState::Unqualified` and nothing is decided from these stamps (intervals close on the monotonic clock), so
/// trusted time (SEAM-06) is not involved (same reasoning as `rack_publisher_proto.rs`).
fn wall_ns() -> i64 {
    #[allow(clippy::disallowed_methods)]
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_nanos()).ok())
        .unwrap_or(0)
}

fn at(t0: Instant, ms: u64) -> Instant {
    t0.checked_add(Duration::from_millis(ms)).unwrap_or(t0)
}

/// Sleeps until `deadline`; `false` if `stop` was raised first.
fn sleep_until(deadline: Instant, stop: &AtomicBool) -> bool {
    loop {
        if stop.load(Ordering::Relaxed) {
            return false;
        }
        let now = Instant::now();
        if now >= deadline {
            return true;
        }
        thread::sleep(
            deadline
                .saturating_duration_since(now)
                .min(Duration::from_millis(50)),
        );
    }
}

fn pct(sorted: &[u64], p: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let i = sorted.len().saturating_sub(1).saturating_mul(p) / 100;
    sorted.get(i).copied().unwrap_or(0)
}

fn dist(v: &[u64]) -> Value {
    let mut s = v.to_vec();
    s.sort_unstable();
    json!({"n": s.len(), "p50": pct(&s, 50), "p95": pct(&s, 95), "p99": pct(&s, 99),
           "max": s.last().copied().unwrap_or(0)})
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex16(s: &str) -> Option<[u8; 16]> {
    if s.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

// ---------------------------------------------------------------------------------------------------------------
// Cursor: `c1.` + base64url(baseline_epoch u64 ‖ seq u64 ‖ scope_tag 8 bytes) (SEAM-18 §3.21)
// ---------------------------------------------------------------------------------------------------------------

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// RFC 4648 §5 base64url without padding.
fn b64url_encode(b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len().div_ceil(3).saturating_mul(4));
    for chunk in b.chunks(3) {
        let byte = |i: usize| u32::from(chunk.get(i).copied().unwrap_or(0));
        let v = (byte(0) << 16) | (byte(1) << 8) | byte(2);
        for i in 0..=chunk.len() {
            let idx = (v >> (18 - 6 * i)) & 0x3f;
            out.push(char::from(B64.get(idx as usize).copied().unwrap_or(b'A')));
        }
    }
    out
}

/// Strict RFC 4648 §5 decoding: no padding, no other alphabet, no non-zero trailing bits.
fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    if bytes.len() % 4 == 1 {
        return None;
    }
    let val = |c: u8| -> Option<u32> {
        Some(u32::from(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        }))
    };
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3 + 2);
    for chunk in bytes.chunks(4) {
        let mut v = 0u32;
        for (i, &c) in chunk.iter().enumerate() {
            v |= val(c)? << (18 - 6 * i);
        }
        let n = chunk.len().saturating_sub(1);
        if v & ((1u32 << (24 - 8 * n)) - 1) != 0 {
            return None;
        }
        for i in 0..n {
            out.push(((v >> (16 - 8 * i)) & 0xff) as u8);
        }
    }
    Some(out)
}

fn scope_tag(key: &hmac::Key, ns: &[u8; 16], epoch: u64) -> [u8; 8] {
    let mut ctx = hmac::Context::with_key(key);
    ctx.update(&TENANT);
    ctx.update(ns);
    ctx.update(&epoch.to_be_bytes());
    let tag = ctx.sign();
    tag.as_ref()
        .get(..8)
        .and_then(|s| <[u8; 8]>::try_from(s).ok())
        .unwrap_or([0; 8])
}

fn encode_cursor(epoch: u64, seq: u64, tag: &[u8; 8]) -> String {
    let mut b = Vec::with_capacity(24);
    b.extend_from_slice(&epoch.to_be_bytes());
    b.extend_from_slice(&seq.to_be_bytes());
    b.extend_from_slice(tag);
    format!("c1.{}", b64url_encode(&b))
}

fn decode_cursor(s: &str) -> Option<(u64, u64, [u8; 8])> {
    let body = s.strip_prefix("c1.")?;
    if body.len() != 32 {
        return None;
    }
    let b = b64url_decode(body)?;
    let epoch = u64::from_be_bytes(b.get(0..8)?.try_into().ok()?);
    let seq = u64::from_be_bytes(b.get(8..16)?.try_into().ok()?);
    let tag = <[u8; 8]>::try_from(b.get(16..24)?).ok()?;
    Some((epoch, seq, tag))
}

fn ct_eq8(a: &[u8; 8], b: &[u8; 8]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[derive(Debug, PartialEq, Eq)]
enum Resume {
    /// No cursor: start with the next closed view.
    Live,
    /// Replay from this seq (inclusive), then continue live.
    Replay(u64),
    /// `reset` with this reason; the client needs a new snapshot.
    Reset(&'static str),
}

/// Decides what a `Last-Event-ID` cursor gets. `from..=to` is the scope ring's retained range (`from = to + 1`
/// when empty). The cursor detects mismatch only; scope comes from the caller's credential.
fn resume(cursor: Option<&str>, epoch: u64, tag: &[u8; 8], from: u64, to: u64) -> Resume {
    let Some(c) = cursor else {
        return Resume::Live;
    };
    // SEAM-18 INV-TEL-26: an expired, mismatched or unavailable cursor yields an explicit reset and a new
    // snapshot, never a silent restart that claims continuity.
    let Some((c_epoch, c_seq, c_tag)) = decode_cursor(c) else {
        return Resume::Reset("cursor_invalid");
    };
    if c_epoch != epoch {
        return Resume::Reset("baseline_replaced");
    }
    if !ct_eq8(&c_tag, tag) {
        return Resume::Reset("cursor_mismatch");
    }
    if c_seq > to {
        return Resume::Reset("cursor_unavailable");
    }
    if c_seq.saturating_add(1) < from {
        return Resume::Reset("cursor_expired");
    }
    Resume::Replay(c_seq.saturating_add(1))
}

// ---------------------------------------------------------------------------------------------------------------
// Replay ring, one per scope (SEAM-18 INV-TEL-09)
// ---------------------------------------------------------------------------------------------------------------

struct Ev {
    seq: u64,
    text: Arc<str>,
}

struct Ring {
    evs: VecDeque<Ev>,
    bytes: usize,
    max_evs: usize,
    max_bytes: usize,
    peak_bytes: usize,
    evicted: u64,
}

impl Ring {
    fn new(max_evs: usize, max_bytes: usize) -> Self {
        Self {
            evs: VecDeque::new(),
            bytes: 0,
            max_evs,
            max_bytes,
            peak_bytes: 0,
            evicted: 0,
        }
    }

    fn push(&mut self, seq: u64, text: Arc<str>) {
        self.bytes = self.bytes.saturating_add(text.len());
        self.evs.push_back(Ev { seq, text });
        // [ARCH] capped by bytes and 60 s; the newest event always stays
        while self.evs.len() > 1 && (self.evs.len() > self.max_evs || self.bytes > self.max_bytes) {
            if let Some(e) = self.evs.pop_front() {
                self.bytes = self.bytes.saturating_sub(e.text.len());
                self.evicted = self.evicted.saturating_add(1);
            }
        }
        self.peak_bytes = self.peak_bytes.max(self.bytes);
    }

    /// Retained `(from, to)`; `(last_closed + 1, last_closed)` when empty.
    fn range(&self, last_closed: u64) -> (u64, u64) {
        match (self.evs.front(), self.evs.back()) {
            (Some(f), Some(b)) => (f.seq, b.seq),
            _ => (last_closed.saturating_add(1), last_closed),
        }
    }

    /// Events from `next` on, a gap if `next` was evicted, and the new `next`.
    fn since(&self, next: u64) -> (Option<(u64, u64)>, Vec<Arc<str>>, u64) {
        let mut next = next;
        let mut gap = None;
        if let Some(f) = self.evs.front()
            && f.seq > next
        {
            // SEAM-18 INV-TEL-26: updates a slow consumer missed are reported as a gap, never skipped silently
            gap = Some((next, f.seq.saturating_sub(1)));
            next = f.seq;
        }
        let evs: Vec<Arc<str>> = self
            .evs
            .iter()
            .filter(|e| e.seq >= next)
            .map(|e| Arc::clone(&e.text))
            .collect();
        if let Some(b) = self.evs.back()
            && b.seq >= next
        {
            next = b.seq.saturating_add(1);
        }
        (gap, evs, next)
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Interval close
// ---------------------------------------------------------------------------------------------------------------

struct Pending {
    collector: usize,
    arrived: Instant,
    frame: NvtcFrame,
}

#[derive(Default)]
struct Closer {
    inbox: Vec<Pending>,
    applied: HashMap<([u8; 16], u16, u16), CounterPoint>,
}

struct CloseOut {
    views: Vec<Value>,
    late_applied: u64,
    dropped_scope: u64,
}

fn class_name(c: TrafficClass) -> &'static str {
    match c {
        TrafficClass::UploadRelay => "upload_relay",
        TrafficClass::GetResultRelay => "get_result_relay",
        TrafficClass::EncodedChunkFetch => "encoded_chunk_fetch",
        TrafficClass::ReplicaWrite => "replica_write",
        TrafficClass::EcFragment => "ec_fragment",
        TrafficClass::MetadataControl => "metadata_control",
        TrafficClass::ExternalBackupExport => "external_backup_export",
        TrafficClass::ClientIngressEgress => "client_ingress_egress",
        _ => "other",
    }
}

fn purpose_name(p: TransferPurpose) -> &'static str {
    match p {
        TransferPurpose::Foreground => "foreground",
        TransferPurpose::Repair => "repair",
        TransferPurpose::Rebalance => "rebalance",
        TransferPurpose::Backup => "backup",
        TransferPurpose::Export => "export",
        _ => "unspecified",
    }
}

fn basis_name(b: ByteBasis) -> &'static str {
    match b {
        ByteBasis::Logical => "logical",
        ByteBasis::Payload => "payload",
        ByteBasis::Link => "link",
        _ => "other",
    }
}

impl Closer {
    fn apply(&mut self, frame: &NvtcFrame) {
        for s in &frame.sections {
            for b in &s.blocks {
                for e in &b.entries {
                    if let Some(p) = CounterPoint::from_entry(b, e) {
                        let k = (b.producer_id, e.key.src_ix, e.key.dst_ix);
                        let newer = self
                            .applied
                            .get(&k)
                            .is_none_or(|q| p.sample_seq >= q.sample_seq);
                        if newer {
                            self.applied.insert(k, p);
                        }
                    }
                }
            }
        }
    }

    /// Closes interval `k` whose collection deadline is `deadline`. Only checkpoints for `k` that arrived by the
    /// deadline count, however late this runs; a later one only repairs cumulative state (MVP §16 L1163).
    fn close(&mut self, k: u64, deadline: Instant) -> CloseOut {
        let inbox = std::mem::take(&mut self.inbox);
        let mut on_time: Vec<Pending> = Vec::new();
        let mut late: Vec<Pending> = Vec::new();
        for p in inbox {
            if p.frame.checkpoint_seq == k && p.arrived <= deadline {
                on_time.push(p);
            } else if p.frame.checkpoint_seq <= k {
                late.push(p);
            } else {
                self.inbox.push(p);
            }
        }
        late.sort_by_key(|p| p.frame.checkpoint_seq);
        let late_applied = u64::try_from(late.len()).unwrap_or(u64::MAX);
        for p in &late {
            self.apply(&p.frame);
        }
        on_time.sort_by_key(|p| p.collector);
        on_time.dedup_by_key(|p| p.collector);
        let mut dropped_scope = 0u64;
        let mut views = Vec::with_capacity(NAMESPACES.len());
        for (ns, _) in NAMESPACES {
            let mut edges = Vec::new();
            for p in &on_time {
                for s in &p.frame.sections {
                    if s.tenant_id != TENANT || s.namespace_id != ns {
                        continue;
                    }
                    for b in &s.blocks {
                        for e in &b.entries {
                            let Some(cur) = CounterPoint::from_entry(b, e) else {
                                continue;
                            };
                            let key = (b.producer_id, e.key.src_ix, e.key.dst_ix);
                            // SEAM-18 INV-TEL-16: a reset or gap never shows as a current 1 s rate
                            let (bps, completeness) = match rate(self.applied.get(&key), &cur) {
                                RateOutcome::Rate { bytes_per_s, .. } => {
                                    (Some(bytes_per_s), "complete")
                                }
                                RateOutcome::GapAverage { bytes_per_s, .. } => {
                                    (Some(bytes_per_s), "gap_average")
                                }
                                RateOutcome::Reset => (None, "reset"),
                                _ => (None, "unavailable"),
                            };
                            edges.push(json!({
                                "producer": hex(&b.producer_id),
                                "src": e.key.src_ix, "dst": e.key.dst_ix,
                                "class": class_name(e.key.class), "purpose": purpose_name(e.key.purpose),
                                "transport": e.key.transport, "basis": basis_name(e.key.basis),
                                "bytes_per_s": bps.map(|v| v.to_string()),
                                "cumulative": cur.end.to_string(),
                                "measured": true, "completeness": completeness,
                            }));
                        }
                    }
                }
            }
            let missing: Vec<String> = COLLECTORS
                .iter()
                .enumerate()
                .filter(|(i, _)| !on_time.iter().any(|p| p.collector == *i))
                .map(|(_, c)| hex(c))
                .collect();
            views.push(json!({
                "seq": k.to_string(),
                "interval": {"index": k.to_string(), "len_ms": PERIOD_MS},
                "coverage": {"expected": COLLECTORS.len(), "reporting": on_time.len(), "missing": missing},
                "edges": edges,
            }));
        }
        for p in &on_time {
            for s in &p.frame.sections {
                if s.tenant_id != TENANT || !NAMESPACES.iter().any(|(n, _)| *n == s.namespace_id) {
                    dropped_scope = dropped_scope.saturating_add(1);
                }
            }
            self.apply(&p.frame);
        }
        CloseOut {
            views,
            late_applied,
            dropped_scope,
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Synthetic collectors and the oracle
// ---------------------------------------------------------------------------------------------------------------

fn base_rate(c: usize, ns: usize, p: u8) -> u64 {
    let c = u64::try_from(c).unwrap_or(0);
    let ns = u64::try_from(ns).unwrap_or(0);
    1_000_000 * (c + 1) + 10_000 * (u64::from(p) + 1) + 1_000 * ns
}

fn cum(c: usize, ns: usize, p: u8, k: u64) -> u64 {
    base_rate(c, ns, p).saturating_mul(k)
}

fn producer_id(c: usize, ns: usize, p: u8) -> [u8; 16] {
    let mut id = [0u8; 16];
    id[0] = NAMESPACES.get(ns).map_or(0, |n| n.0[0]);
    id[1] = u8::try_from(c).unwrap_or(0).saturating_add(1);
    id[2] = p.saturating_add(1);
    id[15] = 0x7a;
    id
}

/// Checkpoint `k` carrying collector `c`'s data scaled by `scale` (1 genuine; the forged frame uses 1,000).
fn checkpoint(c: usize, k: u64, scale: u64) -> NvtcFrame {
    let end = wall_ns();
    let start = end.saturating_sub(1_000_000_000);
    let sections = NAMESPACES
        .iter()
        .enumerate()
        .map(|(nsi, (ns, _))| Section {
            tenant_id: TENANT,
            namespace_id: *ns,
            blocks: (0..PRODUCERS)
                .map(|p| ProducerBlock {
                    producer_id: producer_id(c, nsi, p),
                    boot_seq: 1,
                    boot_nonce: 0x5eed,
                    sample_seq: k,
                    interval_start_wall_ns: start,
                    interval_end_wall_ns: end,
                    interval_len_us: 1_000_000,
                    clock_uncert_us: 0,
                    coverage: Coverage::Complete,
                    clock_state: ClockState::Unqualified,
                    flags: 0,
                    missed_ticks: 0,
                    entries: vec![Entry {
                        key: CounterKey {
                            src_ix: u16::from(p),
                            dst_ix: u16::try_from(c).unwrap_or(0).saturating_add(2),
                            class: if nsi == 0 {
                                TrafficClass::EncodedChunkFetch
                            } else {
                                TrafficClass::ReplicaWrite
                            },
                            purpose: TransferPurpose::Foreground,
                            transport: 0,
                            basis: ByteBasis::Payload,
                            level: KeyLevel::NodeEdge,
                        },
                        kind: EntryKind::CounterPair,
                        unit: Unit::Bytes,
                        aux: 0,
                        v1: cum(c, nsi, p, k).saturating_mul(scale),
                        v2: cum(c, nsi, p, k.saturating_sub(1)).saturating_mul(scale),
                    }],
                })
                .collect(),
        })
        .collect();
    NvtcFrame {
        flags: NVTC_FLAG_LAST_SUBSET,
        collector_id: COLLECTORS.get(c).copied().unwrap_or([0; 16]),
        boot_seq: 1,
        boot_nonce: 0x0c01,
        checkpoint_seq: k,
        topology_revision: 1,
        interval_start_wall_ns: start,
        interval_end_wall_ns: end,
        interval_len_us: 1_000_000,
        clock_uncert_us: 0,
        tick_wall_ns: end,
        subset_index: 0,
        subset_count: 1,
        sections,
    }
}

// ---------------------------------------------------------------------------------------------------------------
// TLS material (test-only identities, in memory per run)
// ---------------------------------------------------------------------------------------------------------------

struct Leaf {
    cert: CertificateDer<'static>,
    key: PrivatePkcs8KeyDer<'static>,
}

struct Pki {
    ca: CertificateDer<'static>,
    server: Leaf,
    /// `col-1`, `col-2`, `sub-a`, `sub-b`.
    clients: Vec<Leaf>,
}

const ID_COL: [usize; 2] = [0, 1];
const ID_SUB: [usize; 2] = [2, 3];

fn pki() -> Result<Pki, Error> {
    let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new())?;
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::DigitalSignature,
    ];
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "nv-stx baseline_proto test CA");
    let ca = ca_params.self_signed(&ca_key)?;
    let issuer = rcgen::Issuer::new(ca_params, ca_key);
    let leaf = |names: Vec<String>, eku: rcgen::ExtendedKeyUsagePurpose| -> Result<Leaf, Error> {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        let mut p = rcgen::CertificateParams::new(names)?;
        p.is_ca = rcgen::IsCa::ExplicitNoCa;
        p.extended_key_usages = vec![eku];
        let cert = p.signed_by(&key, &issuer)?;
        Ok(Leaf {
            cert: cert.der().clone(),
            key: PrivatePkcs8KeyDer::from(key.serialize_der()),
        })
    };
    let server = leaf(
        vec!["localhost".to_owned()],
        rcgen::ExtendedKeyUsagePurpose::ServerAuth,
    )?;
    let mut clients = Vec::new();
    for _ in 0..4 {
        clients.push(leaf(
            Vec::new(),
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
        )?);
    }
    Ok(Pki {
        ca: ca.der().clone(),
        server,
        clients,
    })
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

fn roots(pki: &Pki) -> Result<RootCertStore, Error> {
    let mut r = RootCertStore::empty();
    r.add(pki.ca.clone())?;
    Ok(r)
}

fn server_cfg(pki: &Pki, alpn: &[u8]) -> Result<Arc<ServerConfig>, Error> {
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots(pki)?), provider()).build()?;
    // OD-NET-18 default: non-S3 listeners are TLS 1.3 only
    let mut c = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![pki.server.cert.clone()],
            PrivateKeyDer::Pkcs8(pki.server.key.clone_key()),
        )?;
    c.max_early_data_size = 0; // SEAM-12 INV-NET-06: no 0-RTT on any listener
    c.alpn_protocols = vec![alpn.to_vec()];
    Ok(Arc::new(c))
}

fn client_cfg(pki: &Pki, ident: usize, alpn: &[u8]) -> Result<Arc<ClientConfig>, Error> {
    let leaf = pki
        .clients
        .get(ident)
        .ok_or_else(|| unhealthy("pki-ident"))?;
    let mut c = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots(pki)?)
        .with_client_auth_cert(
            vec![leaf.cert.clone()],
            PrivateKeyDer::Pkcs8(leaf.key.clone_key()),
        )?;
    c.alpn_protocols = vec![alpn.to_vec()];
    Ok(Arc::new(c))
}

fn fingerprint(der: &[u8]) -> [u8; 32] {
    let d = digest::digest(&digest::SHA256, der);
    <[u8; 32]>::try_from(d.as_ref()).unwrap_or([0; 32])
}

// ---------------------------------------------------------------------------------------------------------------
// Baseline state and threads
// ---------------------------------------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Collector(usize),
    Subscriber(usize),
}

struct State {
    epoch: u64,
    tags: Vec<[u8; 8]>,
    generation: u64,
    rings: Vec<Ring>,
    latest: Vec<Option<Value>>,
    last_closed: u64,
    closer: Closer,
}

fn random_u64() -> Result<u64, Error> {
    let mut b = [0u8; 8];
    rand::fill(&mut b).map_err(|_| unhealthy("rand"))?;
    Ok(u64::from_be_bytes(b))
}

impl State {
    fn new(generation: u64, ring_evs: usize, ring_bytes: usize) -> Result<Self, Error> {
        let epoch = random_u64()?;
        let mut kb = [0u8; 32];
        rand::fill(&mut kb).map_err(|_| unhealthy("rand"))?;
        // the per-baseline HMAC key lives only in this process and is never printed
        let key = hmac::Key::new(hmac::HMAC_SHA256, &kb);
        Ok(Self {
            epoch,
            tags: NAMESPACES
                .iter()
                .map(|(ns, _)| scope_tag(&key, ns, epoch))
                .collect(),
            generation,
            rings: NAMESPACES
                .iter()
                .map(|_| Ring::new(ring_evs, ring_bytes))
                .collect(),
            latest: NAMESPACES.iter().map(|_| None).collect(),
            last_closed: 0,
            closer: Closer::default(),
        })
    }

    fn tag(&self, si: usize) -> [u8; 8] {
        self.tags.get(si).copied().unwrap_or([0; 8])
    }

    fn range(&self, si: usize) -> (u64, u64) {
        self.rings.get(si).map_or(
            (self.last_closed.saturating_add(1), self.last_closed),
            |r| r.range(self.last_closed),
        )
    }

    fn retained(&self, si: usize) -> Value {
        let (from, to) = self.range(si);
        json!({"seconds": self.rings.get(si).map_or(0, |r| r.evs.len()),
               "from_seq": from.to_string(), "to_seq": to.to_string()})
    }

    fn scope_json(si: usize) -> Value {
        json!({"tenant_id": hex(&TENANT), "namespace_id": NAMESPACES.get(si).map_or("", |n| n.1)})
    }
}

#[derive(Default)]
struct Counters {
    frames: AtomicU64,
    rejected_identity: AtomicU64,
    refused_role: AtomicU64,
    decode_errors: AtomicU64,
    late_applied: AtomicU64,
    dropped_scope: AtomicU64,
    views: AtomicU64,
    keepalives: AtomicU64,
    /// SSE connections ended by a failed write: the client left, or stalled past the 5 s write timeout.
    write_closed: AtomicU64,
    over_cap: AtomicU64,
}

struct Shared {
    st: Mutex<State>,
    cv: Condvar,
    stop: AtomicBool,
    t0: Instant,
    ring_evs: usize,
    ring_bytes: usize,
    c: Counters,
    resets: Mutex<HashMap<&'static str, u64>>,
    close_at: Mutex<HashMap<(u64, u64), Instant>>,
    close_late_ns: Mutex<Vec<u64>>,
    ring_before_replace: Mutex<Vec<Value>>,
    failures: Mutex<Vec<String>>,
    active_sse: AtomicUsize,
    active_ckpt: AtomicUsize,
    roles: HashMap<[u8; 32], Role>,
    ckpt_cfg: Arc<ServerConfig>,
    mgmt_cfg: Arc<ServerConfig>,
}

impl Shared {
    fn fail(&self, what: &str) {
        lock(&self.failures).push(what.to_owned());
    }
    fn bump(c: &AtomicU64) {
        c.fetch_add(1, Ordering::Relaxed);
    }
}

fn spawn(name: &str, f: impl FnOnce() + Send + 'static) -> Option<JoinHandle<()>> {
    thread::Builder::new().name(name.to_owned()).spawn(f).ok()
}

/// TLS 1.3 handshake on an accepted socket; returns the connection, socket and the peer certificate fingerprint.
fn tls_accept(
    cfg: &Arc<ServerConfig>,
    mut tcp: TcpStream,
) -> Option<(ServerConnection, TcpStream, [u8; 32])> {
    tcp.set_read_timeout(Some(IO_TIMEOUT)).ok()?;
    tcp.set_write_timeout(Some(IO_TIMEOUT)).ok()?;
    // latency-sensitive small records: no Nagle delay (measured: ~40 ms per ack with it, 1 Nov 2026)
    tcp.set_nodelay(true).ok()?;
    let mut conn = ServerConnection::new(Arc::clone(cfg)).ok()?;
    while conn.is_handshaking() {
        conn.complete_io(&mut tcp).ok()?;
    }
    let fp = fingerprint(conn.peer_certificates()?.first()?.as_ref());
    Some((conn, tcp, fp))
}

fn accept_loop(sh: &Arc<Shared>, l: &TcpListener, ckpt: bool) {
    if l.set_nonblocking(true).is_err() {
        sh.fail("listener-nonblocking");
        return;
    }
    let mut conns: Vec<JoinHandle<()>> = Vec::new();
    let mut n = 0u32;
    while !sh.stop.load(Ordering::Relaxed) {
        match l.accept() {
            Ok((tcp, _)) => {
                // bounded before any handshake or thread: a connection over the cap is closed at once
                let (active, cap) = if ckpt {
                    (&sh.active_ckpt, CKPT_CAP)
                } else {
                    (&sh.active_sse, SSE_CAP)
                };
                if active.load(Ordering::Relaxed) >= cap || tcp.set_nonblocking(false).is_err() {
                    Shared::bump(&sh.c.over_cap);
                    continue;
                }
                active.fetch_add(1, Ordering::Relaxed);
                n = n.saturating_add(1);
                let s = Arc::clone(sh);
                let h = if ckpt {
                    spawn(&format!("bl-ingest-{n}"), move || {
                        let _g = ActiveGuard(&s.active_ckpt);
                        ingest(&s, tcp);
                    })
                } else {
                    spawn(&format!("bl-sse-{n}"), move || {
                        let _g = ActiveGuard(&s.active_sse);
                        mgmt_conn(&s, tcp);
                    })
                };
                match h {
                    Some(h) => conns.push(h),
                    None => {
                        active.fetch_sub(1, Ordering::Relaxed);
                    }
                }
            }
            Err(_) => thread::sleep(Duration::from_millis(20)),
        }
    }
    for h in conns {
        let _ = h.join();
    }
}

fn ingest(sh: &Arc<Shared>, tcp: TcpStream) {
    let Some((conn, tcp, fp)) = tls_accept(&sh.ckpt_cfg, tcp) else {
        return;
    };
    let ci = match (sh.roles.get(&fp), conn.alpn_protocol()) {
        (Some(Role::Collector(ci)), Some(ALPN_CKPT)) => *ci,
        _ => {
            // only admitted collector identities may write checkpoints
            Shared::bump(&sh.c.refused_role);
            let mut s = StreamOwned::new(conn, tcp);
            s.conn.send_close_notify();
            let _ = s.flush();
            return;
        }
    };
    let mut s = StreamOwned::new(conn, tcp);
    loop {
        let mut len = [0u8; 4];
        if s.read_exact(&mut len).is_err() {
            return;
        }
        let n = usize::try_from(u32::from_be_bytes(len)).unwrap_or(usize::MAX);
        if n == 0 || n > MAX_FRAME {
            Shared::bump(&sh.c.decode_errors);
            return;
        }
        let mut buf = vec![0u8; n];
        if s.read_exact(&mut buf).is_err() {
            return;
        }
        let arrived = Instant::now();
        let Ok(frame) = NvtcFrame::decode(&buf) else {
            Shared::bump(&sh.c.decode_errors);
            return;
        };
        // SEAM-18 INV-TEL-34: a checkpoint that names another collector than the authenticated peer changes no
        // state (it is dropped and counted, never applied)
        if COLLECTORS.get(ci) != Some(&frame.collector_id) {
            Shared::bump(&sh.c.rejected_identity);
            continue;
        }
        Shared::bump(&sh.c.frames);
        let ack = NvtaFrame {
            collector_id: frame.collector_id,
            boot_seq: frame.boot_seq,
            boot_nonce: frame.boot_nonce,
            acked_checkpoint_seq: frame.checkpoint_seq,
        }
        .encode();
        lock(&sh.st).closer.inbox.push(Pending {
            collector: ci,
            arrived,
            frame,
        });
        // one write per record: a separate length write would sit behind Nagle and the peer's delayed ACK
        let mut rec = u32::try_from(ack.len()).unwrap_or(0).to_be_bytes().to_vec();
        rec.extend_from_slice(&ack);
        if s.write_all(&rec).is_err() || s.flush().is_err() {
            return;
        }
    }
}

fn close_loop(sh: &Arc<Shared>, seconds: u64, replace_at: Instant) {
    let mut replaced = false;
    for k in 1..=seconds {
        let deadline = at(
            sh.t0,
            k.saturating_mul(PERIOD_MS).saturating_add(CLOSE_AFTER_MS),
        );
        if !replaced && replace_at < deadline {
            if !sleep_until(replace_at, &sh.stop) {
                return;
            }
            replaced = true;
            let generation = lock(&sh.st).generation.saturating_add(1);
            match State::new(generation, sh.ring_evs, sh.ring_bytes) {
                Ok(mut fresh) => {
                    let mut st = lock(&sh.st);
                    // a successor keeps the interval numbering (it comes from interval time) and nothing else: the
                    // predecessor's ring is never claimed to survive (SEAM-18 §3.21)
                    fresh.last_closed = st.last_closed;
                    // the first baseline's rings ran for most of the run: they are the replay-ring measurement
                    *lock(&sh.ring_before_replace) = ring_stats(&st);
                    *st = fresh;
                }
                Err(_) => sh.fail("replace-rand"),
            }
            sh.cv.notify_all();
        }
        if !sleep_until(deadline, &sh.stop) {
            return;
        }
        let closed_at = Instant::now();
        lock(&sh.close_late_ns).push(
            u64::try_from(closed_at.saturating_duration_since(deadline).as_nanos())
                .unwrap_or(u64::MAX),
        );
        let mut st = lock(&sh.st);
        let out = st.closer.close(k, deadline);
        sh.c.late_applied
            .fetch_add(out.late_applied, Ordering::Relaxed);
        sh.c.dropped_scope
            .fetch_add(out.dropped_scope, Ordering::Relaxed);
        let epoch = st.epoch;
        for (si, view) in out.views.into_iter().enumerate() {
            let cursor = encode_cursor(epoch, k, &st.tag(si));
            let text: Arc<str> =
                Arc::from(format!("id: {cursor}\nevent: baseline\ndata: {view}\n\n"));
            if let Some(r) = st.rings.get_mut(si) {
                r.push(k, text);
            }
            if let Some(l) = st.latest.get_mut(si) {
                *l = Some(view);
            }
            Shared::bump(&sh.c.views);
        }
        st.last_closed = k;
        drop(st);
        lock(&sh.close_at).insert((epoch, k), closed_at);
        sh.cv.notify_all();
    }
}

enum Route {
    Snapshot(usize),
    Stream(usize),
    NotFound,
}

/// Request line and `Last-Event-ID`; `None` for anything that is not a bounded, well-formed GET.
fn parse_head(head: &str) -> Option<(Route, Option<String>)> {
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let (method, target) = (first.next()?, first.next()?);
    if method != "GET" {
        return Some((Route::NotFound, None));
    }
    let mut cursor = None;
    for l in lines {
        if let Some((k, v)) = l.split_once(':')
            && k.trim().eq_ignore_ascii_case("last-event-id")
        {
            cursor = Some(v.trim().to_owned());
        }
    }
    let parts: Vec<&str> = target
        .strip_prefix("/v1/namespaces/")
        .map(|r| r.split('/').collect())
        .unwrap_or_default();
    let route = match parts.as_slice() {
        [ns, "observability", "racks", leaf] => {
            match (NAMESPACES.iter().position(|(_, n)| n == ns), *leaf) {
                (Some(si), "snapshot") => Route::Snapshot(si),
                (Some(si), "stream") => Route::Stream(si),
                _ => Route::NotFound,
            }
        }
        _ => Route::NotFound,
    };
    Some((route, cursor))
}

/// Reads an HTTP head: at most `HEAD_CAP` bytes within `IO_TIMEOUT` overall (a trickling peer cannot hold it open).
fn read_head<S: Read>(s: &mut S, buf: &mut Vec<u8>) -> Option<String> {
    let mut chunk = [0u8; 1024];
    let started = Instant::now();
    loop {
        if started.elapsed() > IO_TIMEOUT {
            return None;
        }
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8(buf.get(..i)?.to_vec()).ok()?;
            buf.drain(..i.saturating_add(4));
            return Some(head);
        }
        if buf.len() > HEAD_CAP {
            return None;
        }
        let n = s.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(chunk.get(..n)?);
    }
}

struct ActiveGuard<'a>(&'a AtomicUsize);
impl Drop for ActiveGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

fn mgmt_conn(sh: &Arc<Shared>, tcp: TcpStream) {
    let Some((conn, tcp, fp)) = tls_accept(&sh.mgmt_cfg, tcp) else {
        return;
    };
    // SEAM-18 INV-TEL-27: the scope comes from the caller's credential on every connection; a cursor or a path
    // never authorizes anything
    let scope = match (sh.roles.get(&fp), conn.alpn_protocol()) {
        (Some(Role::Subscriber(si)), Some(ALPN_MGMT)) => *si,
        _ => {
            Shared::bump(&sh.c.refused_role);
            let mut s = StreamOwned::new(conn, tcp);
            s.conn.send_close_notify();
            let _ = s.flush();
            return;
        }
    };
    let mut s = StreamOwned::new(conn, tcp);
    let mut buf = Vec::new();
    let req = read_head(&mut s, &mut buf).and_then(|h| parse_head(&h));
    let result = match req {
        Some((Route::Snapshot(si), _)) if si == scope => snapshot(sh, &mut s, si),
        Some((Route::Stream(si), cursor)) if si == scope => stream(sh, &mut s, si, cursor),
        // another scope's path answers exactly like an unknown one, so it reveals nothing
        Some(_) => write_status(&mut s, "404 Not Found"),
        None => write_status(&mut s, "400 Bad Request"),
    };
    if result.is_ok() {
        s.conn.send_close_notify();
        let _ = s.flush();
    }
}

fn write_status<W: Write>(s: &mut W, status: &str) -> std::io::Result<()> {
    write!(
        s,
        "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    )?;
    s.flush()
}

fn snapshot<W: Write>(sh: &Shared, s: &mut W, si: usize) -> std::io::Result<()> {
    let body = {
        let st = lock(&sh.st);
        let (_, to) = st.range(si);
        json!({
            "schema": "nvstx.racks.snapshot.v1",
            "scope": State::scope_json(si),
            "baseline_epoch": format!("{:016x}", st.epoch),
            "cursor": encode_cursor(st.epoch, to, &st.tag(si)),
            "generated_at_wall_ns": wall_ns().to_string(),
            "clock": {"state": "unqualified"},
            "retained": st.retained(si),
            "view": st.latest.get(si).cloned().flatten(),
        })
        .to_string()
    };
    write!(
        s,
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-store\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )?;
    s.flush()
}

fn stream<W: Write>(
    sh: &Shared,
    s: &mut W,
    si: usize,
    cursor: Option<String>,
) -> std::io::Result<()> {
    // [PROPOSED] headers that keep proxies from buffering or compressing the stream (SEAM-18 §3.21)
    write!(
        s,
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-store\r\n\
         X-Accel-Buffering: no\r\nConnection: close\r\n\r\n"
    )?;
    let (generation, decision, hello, epoch, to) = {
        let st = lock(&sh.st);
        let (from, to) = st.range(si);
        let hello = json!({"schema": "nvstx.racks.stream.v1",
            "baseline_epoch": format!("{:016x}", st.epoch), "scope": State::scope_json(si),
            "retained": st.retained(si), "period_ms": PERIOD_MS});
        (
            st.generation,
            resume(cursor.as_deref(), st.epoch, &st.tag(si), from, to),
            hello,
            st.epoch,
            to,
        )
    };
    write!(s, "event: hello\ndata: {hello}\n\n")?;
    let mut next = match decision {
        Resume::Live => to.saturating_add(1),
        Resume::Replay(n) => n,
        Resume::Reset(reason) => {
            *lock(&sh.resets).entry(reason).or_insert(0) += 1;
            let r = json!({"reason": reason, "new_baseline_epoch": format!("{epoch:016x}"),
                           "snapshot_required": true});
            write!(s, "event: reset\ndata: {r}\n\n")?;
            return s.flush();
        }
    };
    s.flush()?;
    let mut last_write = Instant::now();
    loop {
        let (gap, evs) = {
            let mut st = lock(&sh.st);
            loop {
                if sh.stop.load(Ordering::Relaxed) || st.generation != generation {
                    // a replaced baseline closes its streams; clients resume through reset + snapshot
                    return Ok(());
                }
                let (gap, evs, n) = st
                    .rings
                    .get(si)
                    .map_or((None, Vec::new(), next), |r| r.since(next));
                if gap.is_some() || !evs.is_empty() {
                    next = n;
                    break (gap, evs);
                }
                if last_write.elapsed() >= KEEPALIVE {
                    break (None, Vec::new());
                }
                st = sh
                    .cv
                    .wait_timeout(st, Duration::from_millis(250))
                    .unwrap_or_else(PoisonError::into_inner)
                    .0;
            }
        };
        let written = (|| -> std::io::Result<()> {
            if let Some((from, to)) = gap {
                let g = json!({"from_seq": from.to_string(), "to_seq": to.to_string(),
                               "reason": "evicted"});
                write!(s, "event: gap\ndata: {g}\n\n")?;
            }
            if evs.is_empty() && gap.is_none() {
                Shared::bump(&sh.c.keepalives);
                s.write_all(b": ka\n\n")?;
            }
            for e in &evs {
                s.write_all(e.as_bytes())?;
            }
            // [ARCH] each reliable update is flushed promptly (MVP §16 L1177)
            s.flush()
        })();
        if written.is_err() {
            Shared::bump(&sh.c.write_closed);
            return written;
        }
        last_write = Instant::now();
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Collector stand-ins
// ---------------------------------------------------------------------------------------------------------------

type ClientStream = StreamOwned<ClientConnection, TcpStream>;

fn tls_connect(addr: SocketAddr, cfg: &Arc<ClientConfig>) -> Result<ClientStream, String> {
    let tcp = TcpStream::connect(addr).map_err(|e| format!("connect:{e}"))?;
    tcp.set_read_timeout(Some(CLIENT_TIMEOUT))
        .map_err(|e| format!("timeout:{e}"))?;
    tcp.set_write_timeout(Some(IO_TIMEOUT))
        .map_err(|e| format!("timeout:{e}"))?;
    tcp.set_nodelay(true).map_err(|e| format!("nodelay:{e}"))?;
    let name = ServerName::try_from("localhost").map_err(|e| format!("name:{e}"))?;
    let conn = ClientConnection::new(Arc::clone(cfg), name).map_err(|e| format!("tls:{e}"))?;
    Ok(StreamOwned::new(conn, tcp))
}

fn send_frame<W: Write>(s: &mut W, f: &NvtcFrame) -> Result<(), String> {
    let b = f.encode().map_err(|e| format!("encode:{e}"))?;
    let n = u32::try_from(b.len()).map_err(|_| "frame-len".to_owned())?;
    let mut rec = n.to_be_bytes().to_vec();
    rec.extend_from_slice(&b);
    s.write_all(&rec)
        .and_then(|()| s.flush())
        .map_err(|e| format!("send:{e}"))
}

fn collector(sh: &Arc<Shared>, ci: usize, addr: SocketAddr, cfg: &Arc<ClientConfig>) -> Vec<u64> {
    let mut rtt = Vec::new();
    let mut s = match tls_connect(addr, cfg) {
        Ok(s) => s,
        Err(e) => {
            sh.fail(&format!("collector-{ci}-{e}"));
            return rtt;
        }
    };
    let mut k = 0u64;
    loop {
        k = k.saturating_add(1);
        if ci == 1 && k == DROP_K {
            continue; // planted: this checkpoint is never sent
        }
        let mut due_ms = k.saturating_mul(PERIOD_MS);
        if ci == 1 && k == LATE_K {
            due_ms = due_ms.saturating_add(LATE_BY_MS); // planted: misses its 400 ms collection deadline
        }
        if !sleep_until(at(sh.t0, due_ms), &sh.stop) {
            break;
        }
        let sent = Instant::now();
        if let Err(e) = send_frame(&mut s, &checkpoint(ci, k, 1)) {
            sh.fail(&format!("collector-{ci}-{e}"));
            break;
        }
        let mut len = [0u8; 4];
        let mut ack = [0u8; 40];
        let got = s.read_exact(&mut len).and_then(|()| {
            let n = usize::try_from(u32::from_be_bytes(len)).unwrap_or(0);
            ack.get_mut(..n)
                .ok_or_else(|| std::io::Error::other("ack-len"))
                .and_then(|b| s.read_exact(b))
                .map(|()| n)
        });
        let decoded = got
            .ok()
            .and_then(|n| ack.get(..n))
            .and_then(|b| NvtaFrame::decode(b).ok());
        match decoded {
            Some(a)
                if a.acked_checkpoint_seq == k && Some(&a.collector_id) == COLLECTORS.get(ci) =>
            {
                rtt.push(u64::try_from(sent.elapsed().as_nanos()).unwrap_or(u64::MAX));
            }
            _ => {
                sh.fail(&format!("collector-{ci}-ack-{k}"));
                break;
            }
        }
        if ci == 0 && k == FORGED_K {
            // planted: collector 1 claims collector 2's identity with values x 1,000 (must be rejected)
            if let Err(e) = send_frame(&mut s, &checkpoint(1, k, 1_000)) {
                sh.fail(&format!("collector-{ci}-forged-{e}"));
                break;
            }
        }
    }
    s.conn.send_close_notify();
    let _ = s.flush();
    rtt
}

// ---------------------------------------------------------------------------------------------------------------
// Subscriber stand-ins
// ---------------------------------------------------------------------------------------------------------------

struct Sse {
    s: ClientStream,
    buf: Vec<u8>,
    epoch: String,
}

struct SseEvent {
    event: String,
    id: Option<String>,
    data: Value,
    at: Instant,
}

impl Sse {
    /// Next event; `None` at the end of the stream. Comments (`: ka`) are skipped.
    fn next(&mut self) -> Result<Option<SseEvent>, String> {
        let mut chunk = [0u8; 4096];
        loop {
            if let Some(i) = self.buf.windows(2).position(|w| w == b"\n\n") {
                let block: Vec<u8> = self.buf.drain(..i.saturating_add(2)).collect();
                let text = String::from_utf8(block).map_err(|_| "sse-utf8".to_owned())?;
                let (mut event, mut id, mut data) = (String::from("message"), None, String::new());
                let mut fields = false;
                for line in text.lines() {
                    if line.starts_with(':') {
                        continue;
                    }
                    fields = true;
                    if let Some(v) = line.strip_prefix("event: ") {
                        v.clone_into(&mut event);
                    } else if let Some(v) = line.strip_prefix("id: ") {
                        id = Some(v.to_owned());
                    } else if let Some(v) = line.strip_prefix("data: ") {
                        data.push_str(v);
                    }
                }
                if !fields {
                    continue;
                }
                let data: Value = serde_json::from_str(&data).map_err(|_| "sse-json".to_owned())?;
                return Ok(Some(SseEvent {
                    event,
                    id,
                    data,
                    at: Instant::now(),
                }));
            }
            match self.s.read(&mut chunk) {
                Ok(0) => return Ok(None),
                Ok(n) => self
                    .buf
                    .extend_from_slice(chunk.get(..n).unwrap_or_default()),
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
                Err(e) => return Err(format!("sse-read:{e}")),
            }
        }
    }

    fn baseline(&mut self) -> Result<(u64, SseEvent), String> {
        let e = self.next()?.ok_or_else(|| "sse-eof".to_owned())?;
        if e.event != "baseline" {
            return Err(format!("expected-baseline-got-{}", e.event));
        }
        Ok((seq_of(&e.data)?, e))
    }
}

fn seq_of(v: &Value) -> Result<u64, String> {
    v.get("seq")
        .and_then(Value::as_str)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| "view-seq".to_owned())
}

fn request(
    addr: SocketAddr,
    cfg: &Arc<ClientConfig>,
    path: &str,
    cursor: Option<&str>,
) -> Result<(u16, ClientStream, Vec<u8>), String> {
    let mut s = tls_connect(addr, cfg)?;
    let mut req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nAccept: */*\r\n");
    if let Some(c) = cursor {
        req.push_str(&format!("Last-Event-ID: {c}\r\n"));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes())
        .and_then(|()| s.flush())
        .map_err(|e| format!("request:{e}"))?;
    let mut buf = Vec::new();
    let head = read_head(&mut s, &mut buf).ok_or_else(|| "response-head".to_owned())?;
    let status = head
        .split(' ')
        .nth(1)
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| "response-status".to_owned())?;
    Ok((status, s, buf))
}

fn path(ns: &str, leaf: &str) -> String {
    format!("/v1/namespaces/{ns}/observability/racks/{leaf}")
}

fn get_snapshot(
    addr: SocketAddr,
    cfg: &Arc<ClientConfig>,
    ns: &str,
) -> Result<(u16, Value), String> {
    let (status, mut s, mut buf) = request(addr, cfg, &path(ns, "snapshot"), None)?;
    let mut chunk = [0u8; 4096];
    loop {
        match s.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(chunk.get(..n).unwrap_or_default()),
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(format!("snapshot-read:{e}")),
        }
    }
    if buf.is_empty() {
        return Ok((status, Value::Null));
    }
    let v = serde_json::from_slice(&buf).map_err(|_| "snapshot-json".to_owned())?;
    Ok((status, v))
}

fn open_stream(
    addr: SocketAddr,
    cfg: &Arc<ClientConfig>,
    ns: &str,
    cursor: Option<&str>,
) -> Result<Sse, String> {
    let (status, s, buf) = request(addr, cfg, &path(ns, "stream"), cursor)?;
    if status != 200 {
        return Err(format!("stream-status-{status}"));
    }
    let mut sse = Sse {
        s,
        buf,
        epoch: String::new(),
    };
    let hello = sse.next()?.ok_or_else(|| "hello-eof".to_owned())?;
    if hello.event != "hello" {
        return Err("first-event-not-hello".to_owned());
    }
    sse.epoch = hello
        .data
        .get("baseline_epoch")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    Ok(sse)
}

/// Opens with `cursor`, expects `reset` with `reason`, fetches the snapshot and resumes from its cursor: the first
/// two events must be the snapshot's `to_seq + 1` and `+ 2` (no gap), and they and the snapshot's view pass the
/// oracle for scope `nsi`. Returns the new epoch.
fn reset_then_snapshot(
    addr: SocketAddr,
    cfg: &Arc<ClientConfig>,
    nsi: usize,
    cursor: &str,
    reason: &str,
) -> Result<String, String> {
    let ns = NAMESPACES.get(nsi).ok_or_else(|| "scope".to_owned())?.1;
    let mut s = open_stream(addr, cfg, ns, Some(cursor))?;
    let e = s.next()?.ok_or_else(|| format!("{reason}-eof"))?;
    if e.event != "reset"
        || e.data.get("reason").and_then(Value::as_str) != Some(reason)
        || e.data.get("snapshot_required").and_then(Value::as_bool) != Some(true)
    {
        return Err(format!("{reason}-not-reset"));
    }
    let new_epoch = e
        .data
        .get("new_baseline_epoch")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let (status, snap) = get_snapshot(addr, cfg, ns)?;
    if status != 200 || snap.get("baseline_epoch").and_then(Value::as_str) != Some(&new_epoch) {
        return Err(format!("{reason}-snapshot"));
    }
    let to: u64 = snap
        .pointer("/retained/to_seq")
        .and_then(Value::as_str)
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| format!("{reason}-snapshot-to"))?;
    let c = snap
        .get("cursor")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{reason}-snapshot-cursor"))?;
    let mut r = open_stream(addr, cfg, ns, Some(c))?;
    let mut plants = Plants::default();
    if let Some(v) = snap.get("view").filter(|v| !v.is_null()) {
        check_view(v, nsi, &mut plants)?;
    }
    for want in [to.saturating_add(1), to.saturating_add(2)] {
        let (seq, e) = r.baseline()?;
        if seq != want {
            return Err(format!("{reason}-resume-seq-{seq}-want-{want}"));
        }
        check_view(&e.data, nsi, &mut plants)?;
    }
    Ok(new_epoch)
}

#[derive(Default)]
struct Plants {
    late_missing: bool,
    drop_missing: bool,
    late_repaired: bool,
    drop_repaired: bool,
    missing_unplanted: u64,
}

/// Checks one view of scope `nsi` against the oracle `cum()`.
fn check_view(v: &Value, nsi: usize, plants: &mut Plants) -> Result<(), String> {
    let k = seq_of(v)?;
    let col2 = hex(&COLLECTORS[1]);
    let missing: Vec<&str> = v
        .pointer("/coverage/missing")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let edges = v
        .get("edges")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("view-{k}-edges"))?;
    let mut col2_reports = false;
    for e in edges {
        let id = e
            .get("producer")
            .and_then(Value::as_str)
            .and_then(unhex16)
            .ok_or_else(|| format!("view-{k}-producer"))?;
        // SEAM-18 INV-TEL-09: a scope's stream never carries another namespace's producers
        if id[0] != NAMESPACES[nsi].0[0] {
            return Err(format!("scope-leak-view-{k}"));
        }
        let (c, p) = (
            usize::from(id[1].saturating_sub(1)),
            id[2].saturating_sub(1),
        );
        if missing.contains(&hex(COLLECTORS.get(c).unwrap_or(&[0; 16])).as_str()) {
            return Err(format!("missing-collector-has-edges-view-{k}"));
        }
        if c == 1 {
            col2_reports = true;
        }
        let cumulative = e.get("cumulative").and_then(Value::as_str);
        if cumulative != Some(cum(c, nsi, p, k).to_string().as_str()) {
            // a forged (x 1,000) or stale (previous interval) value shows here
            return Err(format!("cumulative-view-{k}-collector-{c}"));
        }
        let complete = e.get("completeness").and_then(Value::as_str) == Some("complete");
        let bps = e.get("bytes_per_s").and_then(Value::as_str);
        if !complete || bps != Some(base_rate(c, nsi, p).to_string().as_str()) {
            return Err(format!("rate-view-{k}-collector-{c}"));
        }
    }
    let col2_missing = missing.contains(&col2.as_str());
    match k {
        LATE_K if !col2_missing => return Err("late-plant-not-missing".to_owned()),
        DROP_K if !col2_missing => return Err("drop-plant-not-missing".to_owned()),
        LATE_K => plants.late_missing = true,
        DROP_K => plants.drop_missing = true,
        _ => {
            if !missing.is_empty() {
                plants.missing_unplanted = plants
                    .missing_unplanted
                    .saturating_add(u64::try_from(missing.len()).unwrap_or(0));
            }
        }
    }
    if col2_reports && k > LATE_K && plants.late_missing {
        plants.late_repaired = true;
    }
    if col2_reports && k > DROP_K && plants.drop_missing {
        plants.drop_repaired = true;
    }
    Ok(())
}

struct Ctx {
    sh: Arc<Shared>,
    mgmt: SocketAddr,
    ckpt: SocketAddr,
    sub: Vec<Arc<ClientConfig>>,
    seconds: u64,
    ring_seconds: u64,
}

#[derive(Default)]
struct LiveOut {
    resume_ok: bool,
    replace_ok: bool,
    plants: Plants,
    flush_ns: Vec<u64>,
    replayed: u64,
    views: u64,
}

/// Step b (current cursor resumes) and step f (replaced baseline), on one live connection of scope A.
fn live(cx: &Ctx, cursor3: &str, seq3: u64) -> Result<LiveOut, String> {
    let mut out = LiveOut::default();
    if !sleep_until(at(cx.sh.t0, 6_000), &cx.sh.stop) {
        return Err("live-stopped".to_owned());
    }
    let ns = NAMESPACES[0].1;
    let opened = Instant::now();
    let mut s = open_stream(cx.mgmt, &cx.sub[0], ns, Some(cursor3))?;
    let epoch = u64::from_str_radix(&s.epoch, 16).map_err(|_| "live-epoch".to_owned())?;
    let mut last = seq3;
    let mut last_cursor = cursor3.to_owned();
    // the loop ends when the replaced baseline closes the stream
    while let Some(e) = s.next()? {
        if e.event != "baseline" {
            return Err(format!("live-unexpected-{}", e.event));
        }
        let seq = seq_of(&e.data)?;
        if seq != last.saturating_add(1) {
            return Err(format!("live-seq-{seq}-after-{last}"));
        }
        // P-23 positive half (SEAM-18 §3.21): a current cursor resumes with the next update, no gap and no reset
        if seq == seq3.saturating_add(2) {
            out.resume_ok = true;
        }
        check_view(&e.data, 0, &mut out.plants)?;
        // flush latency is close -> receipt for updates closed while connected; replayed ones are catch-up
        match lock(&cx.sh.close_at).get(&(epoch, seq)) {
            Some(c) if *c >= opened => out
                .flush_ns
                .push(u64::try_from(e.at.saturating_duration_since(*c).as_nanos()).unwrap_or(0)),
            _ => out.replayed = out.replayed.saturating_add(1),
        }
        out.views = out.views.saturating_add(1);
        last = seq;
        last_cursor = e.id.ok_or_else(|| "live-no-id".to_owned())?;
    }
    if lock(&cx.sh.st).generation == 0 {
        return Err("live-closed-before-replacement".to_owned());
    }
    reset_then_snapshot(cx.mgmt, &cx.sub[0], 0, &last_cursor, "baseline_replaced")?;
    out.replace_ok = true;
    Ok(out)
}

/// Cursors kept from step a.
struct Fresh {
    first: String,
    third: String,
    seq3: u64,
}

/// Step a: a fresh connection without a cursor; keeps the cursors of its first and third updates.
fn fresh(cx: &Ctx) -> Result<Fresh, String> {
    if !sleep_until(at(cx.sh.t0, 300), &cx.sh.stop) {
        return Err("stopped".to_owned());
    }
    let mut s = open_stream(cx.mgmt, &cx.sub[0], NAMESPACES[0].1, None)?;
    let (seq1, e1) = s.baseline()?;
    let first = e1.id.ok_or_else(|| "no-id".to_owned())?;
    s.baseline()?;
    let (seq3, e3) = s.baseline()?;
    if seq3 != seq1.saturating_add(2) {
        return Err("not-contiguous".to_owned());
    }
    let third = e3.id.ok_or_else(|| "no-id".to_owned())?;
    Ok(Fresh { first, third, seq3 })
}

/// Steps c, d and e, beside the live thread; `Ok(true)` when the expired cursor gave reset + snapshot + resume.
fn script_rest(cx: &Ctx, first: &str, third: &str) -> Result<bool, String> {
    let t0 = cx.sh.t0;
    let (a, b) = (NAMESPACES[0].1, NAMESPACES[1].1);
    // c. B presents A's cursor: reset, then B's own snapshot resumes; B's views never carry A's producers
    if !sleep_until(at(t0, 6_500), &cx.sh.stop) {
        return Err("stopped".to_owned());
    }
    reset_then_snapshot(cx.mgmt, &cx.sub[1], 1, third, "cursor_mismatch")?;
    let (st_other, _) = get_snapshot(cx.mgmt, &cx.sub[1], a)?;
    let (st_unknown, _) = get_snapshot(cx.mgmt, &cx.sub[1], "ns_zz")?;
    let (st_own, own) = get_snapshot(cx.mgmt, &cx.sub[1], b)?;
    if st_other != 404 || st_unknown != 404 {
        return Err("other-scope-not-404".to_owned());
    }
    if st_own != 200 {
        return Err("own-scope-snapshot".to_owned());
    }
    // the permitted half returns real content: a closed view of B's own scope
    let v = own
        .get("view")
        .filter(|v| !v.is_null())
        .ok_or_else(|| "own-scope-snapshot-empty".to_owned())?;
    check_view(v, 1, &mut Plants::default())?;
    // d. forged cursors
    if !sleep_until(at(t0, 9_000), &cx.sh.stop) {
        return Err("stopped".to_owned());
    }
    for forged in [
        "c1.AAAA",
        "c2.not-a-cursor",
        "c1.%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%",
    ] {
        let mut s = open_stream(cx.mgmt, &cx.sub[0], a, Some(forged))?;
        let e = s.next()?.ok_or_else(|| "forged-eof".to_owned())?;
        if e.event != "reset"
            || e.data.get("reason").and_then(Value::as_str) != Some("cursor_invalid")
        {
            return Err("forged-cursor-not-reset".to_owned());
        }
    }
    // e. expired cursor (P-23 negative half): reset + snapshot, then the snapshot cursor resumes without a gap
    let expire_ms = cx.ring_seconds.saturating_add(8).saturating_mul(1_000);
    if !sleep_until(at(t0, expire_ms), &cx.sh.stop) {
        return Err("stopped".to_owned());
    }
    reset_then_snapshot(cx.mgmt, &cx.sub[0], 0, first, "cursor_expired")?;
    Ok(true)
}

// ---------------------------------------------------------------------------------------------------------------
// Measurement and the beside child
// ---------------------------------------------------------------------------------------------------------------

fn stat_ticks(stat: &str) -> Option<(u64, u64)> {
    let after = stat.rsplit_once(')')?.1;
    let f: Vec<&str> = after.split_whitespace().collect();
    // fields after the comm: state is index 0, utime is field 14 overall (index 11), stime index 12
    Some((f.get(11)?.parse().ok()?, f.get(12)?.parse().ok()?))
}

fn role_ticks() -> Result<Value, Error> {
    let mut by: HashMap<&'static str, u64> = HashMap::new();
    let dir = std::fs::read_dir("/proc/self/task").map_err(|e| unhealthy(&format!("proc:{e}")))?;
    for t in dir.flatten() {
        let p = t.path();
        let (Ok(comm), Ok(stat)) = (
            std::fs::read_to_string(p.join("comm")),
            std::fs::read_to_string(p.join("stat")),
        ) else {
            continue; // a thread that ended between the listing and the read
        };
        let Some((u, s)) = stat_ticks(&stat) else {
            continue;
        };
        let role = match comm.trim() {
            c if c.starts_with("bl-") => "baseline",
            c if c.starts_with("col-") => "collectors",
            c if c.starts_with("sub-") => "subscribers",
            _ => "other",
        };
        *by.entry(role).or_insert(0) += u.saturating_add(s);
    }
    let stat =
        std::fs::read_to_string("/proc/self/stat").map_err(|e| unhealthy(&format!("proc:{e}")))?;
    let (u, s) = stat_ticks(&stat).ok_or_else(|| unhealthy("proc-stat"))?;
    Ok(json!({"threads_alive_at_sample": by, "process_utime": u, "process_stime": s}))
}

fn memory() -> Result<Value, Error> {
    let status = std::fs::read_to_string("/proc/self/status")
        .map_err(|e| unhealthy(&format!("proc:{e}")))?;
    let kb = |name: &str| -> Option<u64> {
        status
            .lines()
            .find_map(|l| l.strip_prefix(name))
            .and_then(|r| r.split_whitespace().next())
            .and_then(|v| v.parse().ok())
    };
    match (kb("VmRSS:"), kb("VmHWM:")) {
        (Some(rss), Some(hwm)) => Ok(json!({"vm_rss_kb": rss, "vm_hwm_kb": hwm})),
        _ => Err(unhealthy("proc-status")),
    }
}

#[derive(Default)]
struct BesideSeen {
    done: bool,
    unhealthy: bool,
    failed: bool,
}

struct Beside {
    child: Child,
    seen: Arc<Mutex<BesideSeen>>,
    reader: Option<JoinHandle<()>>,
}

impl Drop for Beside {
    /// Every exit path, including an early harness error, leaves no publisher process behind (the run's undo).
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}

fn spawn_beside(seconds: u64) -> Result<Beside, Error> {
    let mut child = Command::new(BESIDE)
        .args([
            "--seconds",
            &seconds.saturating_sub(6).to_string(),
            "--producers",
            "2",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| unhealthy(&format!("beside-spawn:{e}")))?;
    let out = child
        .stdout
        .take()
        .ok_or_else(|| unhealthy("beside-stdout"))?;
    let seen = Arc::new(Mutex::new(BesideSeen::default()));
    let s2 = Arc::clone(&seen);
    // its own reader thread, so a full pipe can never stall the child
    let reader = spawn("beside-out", move || {
        for line in BufReader::new(out).lines().map_while(Result::ok) {
            println!("beside| {line}");
            let mut g = lock(&s2);
            g.done |= line == "nv-stx-proto-done";
            g.unhealthy |= line.starts_with("nv-stx-proto-unhealthy:");
            g.failed |= line.starts_with("nv-stx-proto-fail:");
        }
    });
    Ok(Beside {
        child,
        seen,
        reader,
    })
}

/// `Ok(true)` when the child passed; `Err` maps its outcome (unhealthy stays NO DATA, a failure stays a failure).
fn finish_beside(mut b: Beside) -> Result<bool, Error> {
    let deadline = Instant::now()
        .checked_add(BESIDE_GRACE)
        .unwrap_or_else(Instant::now);
    let status = loop {
        match b.child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(100)),
            _ => break None,
        }
    };
    let Some(status) = status else {
        let _ = b.child.kill();
        let _ = b.child.wait();
        return Err(failed("beside-timeout"));
    };
    if let Some(r) = b.reader.take() {
        let _ = r.join();
    }
    let seen = lock(&b.seen);
    if seen.unhealthy || status.code() == Some(2) {
        return Err(unhealthy("beside-publisher-unhealthy"));
    }
    if seen.failed || !status.success() || !seen.done {
        return Err(failed("beside-publisher-failed"));
    }
    Ok(true)
}

// ---------------------------------------------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------------------------------------------

fn flag(args: &[String], name: &str, default: u64, min: u64, max: u64) -> Result<u64, Error> {
    let v = match args.iter().position(|a| a == name) {
        Some(i) => args
            .get(i.saturating_add(1))
            .ok_or_else(|| failed(&format!("{name} needs a value")))?
            .parse::<u64>()
            .map_err(|_| failed(&format!("{name}: not a number")))?,
        None => default,
    };
    if v < min || v > max {
        return Err(failed(&format!("{name} must be {min}..={max}")));
    }
    Ok(v)
}

fn run() -> Result<(), Error> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let known = ["--seconds", "--ring-seconds", "--ring-bytes", "--beside"];
    for (i, a) in args.iter().enumerate() {
        if i % 2 == 0 && !known.contains(&a.as_str()) {
            return Err(failed(&format!("unknown argument {a}")));
        }
    }
    let seconds = flag(&args, "--seconds", 30, SECONDS_MIN, SECONDS_MAX)?;
    let ring_seconds = flag(
        &args,
        "--ring-seconds",
        RING_SECONDS_MAX,
        RING_SECONDS_MIN,
        RING_SECONDS_MAX,
    )?;
    let ring_bytes = flag(
        &args,
        "--ring-bytes",
        RING_BYTES_MAX,
        RING_BYTES_MIN,
        RING_BYTES_MAX,
    )?;
    if seconds < ring_seconds.saturating_add(20) {
        // the expired-cursor step runs at R + 8 s and the baseline replacement at S - 7.3 s
        return Err(failed("--seconds must be at least --ring-seconds + 20"));
    }
    let beside = match args.iter().position(|a| a == "--beside") {
        // only the publisher prototype of the same build, named literally: no other program can be run
        Some(i) if args.get(i.saturating_add(1)).map(String::as_str) == Some(BESIDE) => true,
        Some(_) => return Err(failed("--beside accepts only ./rack_publisher_proto")),
        None => false,
    };

    let pki = pki().map_err(|e| unhealthy(&format!("pki:{e}")))?;
    let tls = (|| -> Result<_, Error> {
        Ok((
            server_cfg(&pki, ALPN_CKPT)?,
            server_cfg(&pki, ALPN_MGMT)?,
            ID_COL
                .iter()
                .map(|&i| client_cfg(&pki, i, ALPN_CKPT))
                .collect::<Result<Vec<_>, _>>()?,
            ID_SUB
                .iter()
                .map(|&i| client_cfg(&pki, i, ALPN_MGMT))
                .collect::<Result<Vec<_>, _>>()?,
            client_cfg(&pki, ID_SUB[0], ALPN_CKPT)?,
            client_cfg(&pki, ID_COL[0], ALPN_MGMT)?,
        ))
    })()
    .map_err(|e| unhealthy(&format!("tls:{e}")))?;
    let (ckpt_cfg, mgmt_cfg, col_cfgs, sub_cfgs, wrong_ckpt, wrong_mgmt) = tls;
    let mut roles = HashMap::new();
    for (ci, &i) in ID_COL.iter().enumerate() {
        if let Some(l) = pki.clients.get(i) {
            roles.insert(fingerprint(l.cert.as_ref()), Role::Collector(ci));
        }
    }
    for (si, &i) in ID_SUB.iter().enumerate() {
        if let Some(l) = pki.clients.get(i) {
            roles.insert(fingerprint(l.cert.as_ref()), Role::Subscriber(si));
        }
    }
    // SEAM-12 INV-NET-01: loopback only, never a wildcard address
    let ckpt_l = TcpListener::bind("127.0.0.1:0").map_err(|e| unhealthy(&format!("bind:{e}")))?;
    let mgmt_l = TcpListener::bind("127.0.0.1:0").map_err(|e| unhealthy(&format!("bind:{e}")))?;
    let ckpt = ckpt_l
        .local_addr()
        .map_err(|e| unhealthy(&format!("addr:{e}")))?;
    let mgmt = mgmt_l
        .local_addr()
        .map_err(|e| unhealthy(&format!("addr:{e}")))?;
    // harness-health gate before the run: /proc is readable (otherwise no CPU or RSS number exists)
    role_ticks()?;
    memory()?;

    let ring_evs = usize::try_from(ring_seconds).unwrap_or(60);
    let ring_bytes = usize::try_from(ring_bytes).unwrap_or(4 * 1024 * 1024);
    let mut child = if beside {
        Some(spawn_beside(seconds)?)
    } else {
        None
    };
    let t0 = Instant::now();
    let sh = Arc::new(Shared {
        st: Mutex::new(State::new(0, ring_evs, ring_bytes)?),
        cv: Condvar::new(),
        stop: AtomicBool::new(false),
        t0,
        ring_evs,
        ring_bytes,
        c: Counters::default(),
        resets: Mutex::new(HashMap::new()),
        close_at: Mutex::new(HashMap::new()),
        close_late_ns: Mutex::new(Vec::new()),
        ring_before_replace: Mutex::new(Vec::new()),
        failures: Mutex::new(Vec::new()),
        active_sse: AtomicUsize::new(0),
        active_ckpt: AtomicUsize::new(0),
        roles,
        ckpt_cfg,
        mgmt_cfg,
    });
    let mut handles: Vec<JoinHandle<()>> = Vec::new();
    let s = Arc::clone(&sh);
    handles.extend(spawn("bl-ckpt-accept", move || {
        accept_loop(&s, &ckpt_l, true)
    }));
    let s = Arc::clone(&sh);
    handles.extend(spawn("bl-mgmt-accept", move || {
        accept_loop(&s, &mgmt_l, false)
    }));
    let s = Arc::clone(&sh);
    let replace_at = at(t0, seconds.saturating_mul(1_000).saturating_sub(7_300));
    handles.extend(spawn("bl-close", move || {
        close_loop(&s, seconds, replace_at)
    }));
    let rtts: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(Vec::new()));
    let mut col_handles = Vec::new();
    for (ci, cfg) in col_cfgs.into_iter().enumerate() {
        let (s, r) = (Arc::clone(&sh), Arc::clone(&rtts));
        col_handles.extend(spawn(&format!("col-{}", ci.saturating_add(1)), move || {
            let v = collector(&s, ci, ckpt, &cfg);
            lock(&r).extend(v);
        }));
    }
    if handles.len() != 3 || col_handles.len() != 2 {
        sh.stop.store(true, Ordering::Relaxed);
        return Err(unhealthy("thread-spawn"));
    }

    let cx = Arc::new(Ctx {
        sh: Arc::clone(&sh),
        mgmt,
        ckpt,
        sub: sub_cfgs,
        seconds,
        ring_seconds,
    });
    // step a, then the live connection (b, f) beside the rest of the script (c, d, e, g)
    let mut live_out = LiveOut::default();
    let mut reset_ok = false;
    match fresh(&cx) {
        Err(e) => sh.fail(&format!("fresh-{e}")),
        Ok(f) => {
            let (c2, t3, seq3) = (Arc::clone(&cx), f.third.clone(), f.seq3);
            let live_h = thread::Builder::new()
                .name("sub-live".to_owned())
                .spawn(move || live(&c2, &t3, seq3))
                .map_err(|e| unhealthy(&format!("spawn:{e}")))?;
            wrong_role(&cx, &wrong_ckpt, &wrong_mgmt);
            match script_rest(&cx, &f.first, &f.third) {
                Ok(ok) => reset_ok = ok,
                Err(e) => sh.fail(&e),
            }
            match live_h.join() {
                Ok(Ok(o)) => live_out = o,
                Ok(Err(e)) => sh.fail(&e),
                Err(_) => sh.fail("live-panicked"),
            }
        }
    }
    let _ = sleep_until(at(t0, seconds.saturating_mul(1_000)), &sh.stop);
    // sample while the long-lived threads are alive, then stop everything
    let cpu = role_ticks()?;
    let mem = memory()?;
    sh.stop.store(true, Ordering::Relaxed);
    sh.cv.notify_all();
    for h in col_handles.into_iter().chain(handles) {
        let _ = h.join();
    }
    let beside_ok = child.take().map(finish_beside);
    report(
        &sh,
        &cx,
        &live_out,
        reset_ok,
        &lock(&rtts),
        cpu,
        mem,
        beside_ok,
    )
}

fn ring_stats(st: &State) -> Vec<Value> {
    st.rings
        .iter()
        .zip(NAMESPACES)
        .map(|(r, (_, n))| {
            json!({"scope": n, "peak_bytes": r.peak_bytes, "bytes_end": r.bytes,
                   "retained_end": r.evs.len(), "evicted": r.evicted})
        })
        .collect()
}

fn wrong_role(cx: &Ctx, wrong_ckpt: &Arc<ClientConfig>, wrong_mgmt: &Arc<ClientConfig>) {
    // g. a subscriber certificate on the checkpoint listener and a collector certificate on the management
    // listener: the baseline counts both refusals; the collectors' acknowledgements are the paired positive
    if let Ok(mut s) = tls_connect(cx.ckpt, wrong_ckpt) {
        let _ = send_frame(&mut s, &checkpoint(0, 1, 1));
        let mut b = [0u8; 1];
        let _ = s.read(&mut b);
    }
    if let Ok((_, mut s, _)) = request(
        cx.mgmt,
        wrong_mgmt,
        &path(NAMESPACES[0].1, "snapshot"),
        None,
    ) {
        let mut b = [0u8; 1];
        let _ = s.read(&mut b);
    }
}

#[allow(clippy::too_many_arguments)]
fn report(
    sh: &Shared,
    cx: &Ctx,
    live_out: &LiveOut,
    reset_ok: bool,
    rtts: &[u64],
    cpu: Value,
    mem: Value,
    beside: Option<Result<bool, Error>>,
) -> Result<(), Error> {
    let c = &sh.c;
    let ld = |a: &AtomicU64| a.load(Ordering::Relaxed);
    let resets = lock(&sh.resets).clone();
    let rings = ring_stats(&lock(&sh.st));
    let first_rings = lock(&sh.ring_before_replace).clone();
    let p = &live_out.plants;
    println!(
        "{}",
        json!({
            "seconds": cx.seconds,
            "ring": {"max_events": sh.ring_evs, "max_bytes": sh.ring_bytes,
                     "per_scope_first_baseline": first_rings, "per_scope_final_baseline": rings},
            "close_late_ns": dist(&lock(&sh.close_late_ns)),
            "sse_flush_ns": dist(&live_out.flush_ns),
            "ckpt_ack_rtt_ns": dist(rtts),
            "counts": {
                "frames": ld(&c.frames), "views": ld(&c.views), "live_views_checked": live_out.views,
                "live_views_replayed": live_out.replayed,
                "late_applied": ld(&c.late_applied), "rejected_identity": ld(&c.rejected_identity),
                "refused_role": ld(&c.refused_role), "decode_errors": ld(&c.decode_errors),
                "dropped_scope": ld(&c.dropped_scope), "keepalives": ld(&c.keepalives),
                "write_closed": ld(&c.write_closed), "over_cap": ld(&c.over_cap),
                "missing_unplanted": p.missing_unplanted, "resets": resets,
            },
            "cpu_ticks": cpu,
            "memory": mem,
            "beside": beside.as_ref().map(|b| b.is_ok()),
        })
    );
    let mut fails = lock(&sh.failures).clone();
    let mut need = |cond: bool, what: &str| {
        if !cond {
            fails.push(what.to_owned());
        }
    };
    need(
        ld(&c.rejected_identity) == 1,
        "forged-checkpoint-not-rejected",
    );
    need(ld(&c.refused_role) == 2, "wrong-role-not-refused");
    need(ld(&c.late_applied) >= 1, "late-checkpoint-not-applied");
    need(p.late_missing && p.drop_missing, "plant-missing-unobserved");
    need(p.late_repaired && p.drop_repaired, "plant-unobserved");
    need(live_out.resume_ok, "resume-current-cursor");
    need(reset_ok, "reset-expired-cursor");
    need(live_out.replace_ok, "reset-baseline-replaced");
    for r in [
        "cursor_mismatch",
        "cursor_invalid",
        "cursor_expired",
        "baseline_replaced",
    ] {
        need(resets.get(r).copied().unwrap_or(0) >= 1, &format!("no-{r}"));
    }
    if live_out.resume_ok {
        println!("nv-stx-baseline-resume-ok");
    }
    if reset_ok {
        println!("nv-stx-baseline-reset-ok");
    }
    // a product failure is reported as one even if the beside run was unhealthy (SEAM-01 §3.20)
    if let Some(f) = fails.first() {
        for more in fails.iter().skip(1) {
            println!("nv-stx-baseline-fail:{more}");
        }
        return Err(failed(f));
    }
    match beside {
        Some(Err(e)) => return Err(e),
        Some(Ok(_)) => println!("nv-stx-baseline-beside-ok"),
        None => {}
    }
    println!("nv-stx-baseline-done");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(b: u8) -> hmac::Key {
        hmac::Key::new(hmac::HMAC_SHA256, &[b; 32])
    }

    #[test]
    fn ct_tel_35_base64url_rfc4648_vectors_and_strictness() {
        for (raw, enc) in [
            (&b""[..], ""),
            (b"f", "Zg"),
            (b"fo", "Zm8"),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg"),
            (b"fooba", "Zm9vYmE"),
            (b"foobar", "Zm9vYmFy"),
            (&[0xfb, 0xff], "-_8"),
        ] {
            assert_eq!(b64url_encode(raw), enc);
            assert_eq!(b64url_decode(enc).as_deref(), Some(raw));
        }
        // padding, the standard alphabet, a lone trailing character and non-zero trailing bits are refused
        for bad in ["Zg==", "+/8", "Z", "Zh", "Zm9", "Zm9vY"] {
            assert_eq!(b64url_decode(bad), None, "{bad}");
        }
    }

    #[test]
    fn ct_tel_35_cursor_round_trip_and_tamper_is_refused() {
        let k = key(1);
        let (ns, epoch) = (NAMESPACES[0].0, 0x1234_5678_9abc_def0);
        let tag = scope_tag(&k, &ns, epoch);
        let c = encode_cursor(epoch, 42, &tag);
        assert_eq!(c.len(), 35);
        assert_eq!(decode_cursor(&c), Some((epoch, 42, tag)));
        assert_eq!(resume(Some(&c), epoch, &tag, 10, 50), Resume::Replay(43));
        // falsification: every single-bit flip of the epoch or the scope tag is refused. The seq is a replay
        // position, not authority, so the contract (HMAC over tenant, namespace and epoch) does not cover it.
        let raw = b64url_decode(c.strip_prefix("c1.").unwrap()).unwrap();
        for byte in (0..8).chain(16..24) {
            for bit in 0..8 {
                let mut t = raw.clone();
                t[byte] ^= 1 << bit;
                let tc = format!("c1.{}", b64url_encode(&t));
                assert!(
                    matches!(resume(Some(&tc), epoch, &tag, 10, 50), Resume::Reset(_)),
                    "byte {byte} bit {bit}"
                );
            }
        }
    }

    #[test]
    fn ct_tel_35_scope_tag_differs_per_namespace_epoch_and_key() {
        let k = key(1);
        let a = scope_tag(&k, &NAMESPACES[0].0, 7);
        assert_ne!(a, scope_tag(&k, &NAMESPACES[1].0, 7));
        assert_ne!(a, scope_tag(&k, &NAMESPACES[0].0, 8));
        assert_ne!(a, scope_tag(&key(2), &NAMESPACES[0].0, 7));
        assert_eq!(a, scope_tag(&k, &NAMESPACES[0].0, 7));
    }

    #[test]
    fn ct_tel_35_resume_decisions() {
        let k = key(3);
        let (e, ns) = (99u64, NAMESPACES[0].0);
        let tag = scope_tag(&k, &ns, e);
        let other = scope_tag(&k, &NAMESPACES[1].0, e);
        let cur = |seq| encode_cursor(e, seq, &tag);
        // retained 10..=50
        assert_eq!(resume(None, e, &tag, 10, 50), Resume::Live);
        assert_eq!(resume(Some(&cur(50)), e, &tag, 10, 50), Resume::Replay(51));
        assert_eq!(resume(Some(&cur(9)), e, &tag, 10, 50), Resume::Replay(10));
        assert_eq!(
            resume(Some(&cur(8)), e, &tag, 10, 50),
            Resume::Reset("cursor_expired")
        );
        assert_eq!(
            resume(Some(&cur(51)), e, &tag, 10, 50),
            Resume::Reset("cursor_unavailable")
        );
        assert_eq!(
            resume(Some(&encode_cursor(e + 1, 20, &tag)), e, &tag, 10, 50),
            Resume::Reset("baseline_replaced")
        );
        assert_eq!(
            resume(Some(&encode_cursor(e, 20, &other)), e, &tag, 10, 50),
            Resume::Reset("cursor_mismatch")
        );
        assert_eq!(
            resume(Some("c1.garbage"), e, &tag, 10, 50),
            Resume::Reset("cursor_invalid")
        );
        // an empty ring after a replacement: the snapshot cursor (seq = last closed) waits for the next update
        assert_eq!(resume(Some(&cur(30)), e, &tag, 31, 30), Resume::Replay(31));
    }

    #[test]
    fn ct_tel_35_ring_caps_by_count_and_bytes_and_reports_gaps() {
        let mut r = Ring::new(3, 1_000);
        for seq in 1..=5 {
            r.push(seq, Arc::from("x".repeat(100)));
        }
        assert_eq!(r.range(5), (3, 5));
        assert_eq!(r.evicted, 2);
        assert_eq!(r.bytes, 300);
        let (gap, evs, next) = r.since(4);
        assert_eq!((gap, evs.len(), next), (None, 2, 6));
        // the next update a client needs was evicted: an explicit gap, then the retained updates
        let (gap, evs, next) = r.since(1);
        assert_eq!((gap, evs.len(), next), (Some((1, 2)), 3, 6));
        let (gap, evs, next) = r.since(6);
        assert_eq!((gap, evs.len(), next), (None, 0, 6));
        // the byte cap binds before the count cap
        let mut b = Ring::new(60, 250);
        for seq in 1..=4 {
            b.push(seq, Arc::from("y".repeat(100)));
        }
        assert_eq!(b.range(4), (3, 4));
        // peak is the most ever retained after eviction (the number the run reports)
        assert_eq!(b.peak_bytes, 200);
        assert!(b.bytes <= 250);
        // the newest update stays even when it alone is over the cap
        let mut one = Ring::new(60, 10);
        one.push(1, Arc::from("z".repeat(100)));
        assert_eq!(one.range(1), (1, 1));
    }

    #[test]
    fn ct_tel_35_close_lists_late_collectors_missing_and_repairs_later() {
        let t0 = Instant::now();
        let deadline = |k: u64| at(t0, k * PERIOD_MS + CLOSE_AFTER_MS);
        let mut c = Closer::default();
        let push = |c: &mut Closer, ci: usize, k: u64, arrived: Instant| {
            c.inbox.push(Pending {
                collector: ci,
                arrived,
                frame: checkpoint(ci, k, 1),
            });
        };
        for k in 1..=3 {
            push(&mut c, 0, k, at(t0, k * PERIOD_MS));
            // collector 2's checkpoint 2 arrives 300 ms after its deadline
            let late = if k == 2 { 700 } else { 0 };
            push(&mut c, 1, k, at(t0, k * PERIOD_MS + late));
        }
        let mut plants = Plants::default();
        let v1 = c.close(1, deadline(1));
        assert_eq!(v1.late_applied, 0);
        check_view(&v1.views[0], 0, &mut plants).unwrap();
        check_view(&v1.views[1], 1, &mut plants).unwrap();
        let v2 = c.close(2, deadline(2));
        // it is already queued when interval 2 closes (arrived after the deadline, before the close ran): it
        // repairs cumulative state only
        assert_eq!(v2.late_applied, 1, "the late checkpoint repairs state");
        let missing = v2.views[0].pointer("/coverage/missing").unwrap();
        assert_eq!(missing, &json!([hex(&COLLECTORS[1])]));
        // no edge of the late collector in the closed view
        assert!(
            v2.views[0]["edges"]
                .as_array()
                .unwrap()
                .iter()
                .all(|e| unhex16(e["producer"].as_str().unwrap()).unwrap()[1] == 1)
        );
        let v3 = c.close(3, deadline(3));
        assert_eq!(v3.late_applied, 0);
        // view 3 carries collector 2's current interval, never the late interval 2 relabelled
        check_view(&v3.views[0], 0, &mut plants).unwrap();
        check_view(&v3.views[1], 1, &mut plants).unwrap();
        assert_eq!(
            v3.views[0]["coverage"]["missing"].as_array().unwrap().len(),
            0
        );
    }

    #[test]
    fn ct_tel_35_view_oracle_rejects_forged_and_foreign_values() {
        let t0 = Instant::now();
        let mut c = Closer::default();
        // a frame carrying collector 2's data x 1,000 (the forged shape), if it ever got past the identity check
        c.inbox.push(Pending {
            collector: 1,
            arrived: t0,
            frame: checkpoint(1, 1, 1_000),
        });
        let v = c.close(1, at(t0, 1_400));
        assert!(check_view(&v.views[0], 0, &mut Plants::default()).is_err());
        // namespace B's view checked as namespace A is a scope leak
        let mut c = Closer::default();
        c.inbox.push(Pending {
            collector: 0,
            arrived: t0,
            frame: checkpoint(0, 1, 1),
        });
        let v = c.close(1, at(t0, 1_400));
        assert_eq!(
            check_view(&v.views[1], 0, &mut Plants::default()),
            Err("scope-leak-view-1".to_owned())
        );
        check_view(&v.views[1], 1, &mut Plants::default()).unwrap();
    }

    #[test]
    fn ct_tel_35_request_parsing_is_bounded() {
        let (r, c) = parse_head(
            "GET /v1/namespaces/ns_b/observability/racks/stream HTTP/1.1\r\nLast-Event-ID: c1.x",
        )
        .unwrap();
        assert!(matches!(r, Route::Stream(1)));
        assert_eq!(c.as_deref(), Some("c1.x"));
        for t in [
            "/v1/namespaces/ns_zz/observability/racks/stream",
            "/v1/namespaces/ns_a/observability/racks/stream/x",
            "/v1/namespaces/../observability/racks/snapshot",
        ] {
            let (r, _) = parse_head(&format!("GET {t} HTTP/1.1")).unwrap();
            assert!(matches!(r, Route::NotFound), "{t}");
        }
        let (r, _) =
            parse_head("POST /v1/namespaces/ns_a/observability/racks/snapshot HTTP/1.1").unwrap();
        assert!(matches!(r, Route::NotFound));
        let mut long = std::io::Cursor::new(vec![b'a'; HEAD_CAP + 2_000]);
        assert_eq!(read_head(&mut long, &mut Vec::new()), None);
    }
}
