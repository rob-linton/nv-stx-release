//! Per-stage meters (SEAM-05 §8 "Counters", "Pipelining"; D36 per-stage bottleneck budget).
//!
//! Each pipeline stage owns one [`StageMeter`]. Updating it is a handful of relaxed atomic adds: no allocation, no lock,
//! no message per record (SEAM-05 §8: no contended global counter per I/O). A [`StageReport`] snapshot gives the
//! stage's **service rate**, logical bytes per busy second, which is the capacity figure the D36 bottleneck budget
//! compares across stages, and its throughput over the elapsed window. The narrowest stage is the one with the lowest
//! service rate per unit of concurrency.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// Counters for one pipeline stage. Shared by the stage's workers; all updates are relaxed atomics.
#[derive(Debug)]
pub struct StageMeter {
    name: &'static str,
    items: AtomicU64,
    bytes: AtomicU64,
    busy_ns: AtomicU64,
    wait_in_ns: AtomicU64,
    blocked_out_ns: AtomicU64,
    peak_depth: AtomicU64,
}

impl StageMeter {
    /// A meter for the stage `name` (a static label, so a report never allocates for it).
    pub const fn new(name: &'static str) -> Self {
        Self {
            name,
            items: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
            busy_ns: AtomicU64::new(0),
            wait_in_ns: AtomicU64::new(0),
            blocked_out_ns: AtomicU64::new(0),
            peak_depth: AtomicU64::new(0),
        }
    }

    /// One item of `bytes` logical bytes processed in `busy` time.
    pub fn record(&self, bytes: u64, busy: Duration) {
        self.items.fetch_add(1, Ordering::Relaxed);
        self.bytes.fetch_add(bytes, Ordering::Relaxed);
        self.busy_ns.fetch_add(nanos(busy), Ordering::Relaxed);
    }

    /// Time spent waiting for input (the upstream stage was slower).
    pub fn waited_for_input(&self, d: Duration) {
        self.wait_in_ns.fetch_add(nanos(d), Ordering::Relaxed);
    }

    /// Time spent blocked on a full output channel (backpressure from downstream).
    pub fn blocked_on_output(&self, d: Duration) {
        self.blocked_out_ns.fetch_add(nanos(d), Ordering::Relaxed);
    }

    /// The input queue depth observed; the peak is kept.
    pub fn observe_depth(&self, depth: u64) {
        self.peak_depth.fetch_max(depth, Ordering::Relaxed);
    }

    /// A snapshot over `elapsed` wall time.
    pub fn report(&self, elapsed: Duration) -> StageReport {
        StageReport {
            stage: self.name,
            items: self.items.load(Ordering::Relaxed),
            bytes: self.bytes.load(Ordering::Relaxed),
            busy: Duration::from_nanos(self.busy_ns.load(Ordering::Relaxed)),
            waited_for_input: Duration::from_nanos(self.wait_in_ns.load(Ordering::Relaxed)),
            blocked_on_output: Duration::from_nanos(self.blocked_out_ns.load(Ordering::Relaxed)),
            peak_depth: self.peak_depth.load(Ordering::Relaxed),
            elapsed,
        }
    }
}

fn nanos(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

/// A stage's figures over one measurement window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StageReport {
    /// The stage label.
    pub stage: &'static str,
    /// Items processed.
    pub items: u64,
    /// Logical bytes processed.
    pub bytes: u64,
    /// Total busy time across the stage's workers.
    pub busy: Duration,
    /// Total time waiting for input.
    pub waited_for_input: Duration,
    /// Total time blocked on a full output channel.
    pub blocked_on_output: Duration,
    /// The deepest input queue observed.
    pub peak_depth: u64,
    /// The wall-clock window.
    pub elapsed: Duration,
}

impl StageReport {
    /// Logical bytes per busy second of one worker: the per-worker service rate. `None` if never busy. The SEAM-18
    /// §3.12.1 stage service rate, Δbytes / (Δbusy / concurrency), is this times the stage's worker count.
    pub fn per_worker_service_rate_bytes_per_s(&self) -> Option<f64> {
        rate(self.bytes, self.busy)
    }

    /// Logical bytes per elapsed second: the stage's achieved throughput. `None` for an empty window.
    pub fn throughput_bytes_per_s(&self) -> Option<f64> {
        rate(self.bytes, self.elapsed)
    }

    /// The `nv-stx.stage-meter.v1` line the D36 beds parse (format agreed with nv-stx3, owner of
    /// `nv_stx_telemetry::stage`, 2 November 2026). One JSON object per line, fixed key order, no spaces,
    /// non-negative integers only. Counters are cumulative except `peak_depth` (a level); `t_ns` is monotonic since the
    /// meter started. Beds take deltas: rate = Δbytes/Δt, utilisation = Δbusy/(Δt × concurrency), service rate =
    /// Δbytes/(Δbusy/concurrency). When `nv_stx_telemetry::stage` lands, this meter is replaced by it and this line by
    /// its `StageLine::write`, which writes the same bytes.
    pub fn to_stage_meter_v1_line(
        &self,
        run: &str,
        seq: u64,
        t_ns: u64,
        dir: Direction,
        concurrency: u64,
    ) -> String {
        format!(
            concat!(
                "{{\"schema\":\"nv-stx.stage-meter.v1\",\"run\":\"{}\",\"seq\":{},\"t_ns\":{},\"dir\":\"{}\",",
                "\"stage\":\"{}\",\"concurrency\":{},\"bytes\":{},\"ops\":{},\"busy_ns\":{},\"wait_in_ns\":{},",
                "\"blocked_out_ns\":{},\"peak_depth\":{}}}"
            ),
            run,
            seq,
            t_ns,
            dir.as_str(),
            self.stage,
            concurrency,
            self.bytes,
            self.items,
            self.busy.as_nanos(),
            self.waited_for_input.as_nanos(),
            self.blocked_on_output.as_nanos(),
            self.peak_depth,
        )
    }
}

/// The pipeline a stage belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// The write pipeline (`ingest`, `transform`, `stage`, `durability`, `publish`, `ack`).
    Write,
    /// The read pipeline (`resolve`, `plan`, `read`, `verify`, `decode`, `emit`).
    Read,
}

impl Direction {
    /// The line's `dir` value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Write => "write",
            Self::Read => "read",
        }
    }
}

fn rate(bytes: u64, over: Duration) -> Option<f64> {
    let s = over.as_secs_f64();
    (s > 0.0).then(|| bytes as f64 / s)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn rates_are_bytes_per_busy_and_per_elapsed_second() {
        let m = StageMeter::new("media");
        m.record(1_000_000, Duration::from_millis(250));
        m.record(1_000_000, Duration::from_millis(250));
        m.observe_depth(3);
        m.observe_depth(1);
        let r = m.report(Duration::from_secs(1));
        assert_eq!((r.items, r.bytes, r.peak_depth), (2, 2_000_000, 3));
        // 2 MB in 0.5 s busy: 4 MB/s per-worker capacity; 2 MB over 1 s elapsed: 2 MB/s achieved
        assert_eq!(r.per_worker_service_rate_bytes_per_s(), Some(4_000_000.0));
        assert_eq!(r.throughput_bytes_per_s(), Some(2_000_000.0));
    }

    #[test]
    fn an_idle_stage_has_no_rate() {
        let r = StageMeter::new("idle").report(Duration::ZERO);
        assert_eq!(r.per_worker_service_rate_bytes_per_s(), None);
        assert_eq!(r.throughput_bytes_per_s(), None);
    }

    /// Byte-exact against nv-stx3's `nv-stx.stage-meter.v1` sample line (2 November 2026; golden fixture
    /// `schemas/telemetry/fixtures/stage-meter/valid-write.jsonl` on PR/d36-stage-meter-telemetry ac6a5d0d), an oracle
    /// this meter did not produce. The same counters are reached through the meter's own API.
    #[test]
    fn stage_meter_v1_line_matches_the_agreed_sample_byte_for_byte() {
        const SAMPLE: &str = "{\"schema\":\"nv-stx.stage-meter.v1\",\"run\":\"t1-put-16m\",\"seq\":2,\"t_ns\":1000000000,\"dir\":\"write\",\"stage\":\"durability\",\"concurrency\":4,\"bytes\":2147483648,\"ops\":128,\"busy_ns\":3200000000,\"wait_in_ns\":500000000,\"blocked_out_ns\":0,\"peak_depth\":7}";
        let m = StageMeter::new("durability");
        for _ in 0..128 {
            m.record(16 << 20, Duration::from_millis(25));
        }
        m.waited_for_input(Duration::from_millis(500));
        m.observe_depth(7);
        m.observe_depth(3);
        let line = m.report(Duration::from_secs(1)).to_stage_meter_v1_line(
            "t1-put-16m",
            2,
            1_000_000_000,
            Direction::Write,
            4,
        );
        assert_eq!(line, SAMPLE);
        assert!(!line.contains('\n') && !line.contains(' '));
    }
}
