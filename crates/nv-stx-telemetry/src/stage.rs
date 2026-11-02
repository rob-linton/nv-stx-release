//! Stage meters and the `nv-stx.stage-meter.v1` bench line (SEAM-18 §3.12.1, 0.9; D36).
//!
//! The data path keeps one [`StageMeter`] per pipeline stage. Benchmarks and bed probes print [`StageLine`]s, and
//! readers derive per-stage rates with [`delta`].
//! - Like the `live` module, nothing here reads a clock, allocates on the hot path or does I/O: callers time with
//!   their own monotonic clock and pass durations and `t_ns`.
//! - Counters wrap only after 2^64 units (about 18 EB, or 584 years of nanoseconds). A reader that sees a counter
//!   go backwards treats the interval as a reset (NO DATA), so even a wrap is never read as a value.
//! - The line is written in one canonical form, and [`parse_line`] accepts exactly that form. Other readers may use
//!   any JSON parser with `schemas/telemetry/stage-meter.v1.schema.json`.

use std::fmt;
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// The line's `schema` value.
pub const SCHEMA: &str = "nv-stx.stage-meter.v1";

/// Pipeline direction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Dir {
    /// The write pipeline.
    Write,
    /// The read pipeline.
    Read,
}

impl Dir {
    /// Wire name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Write => "write",
            Self::Read => "read",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "write" => Some(Self::Write),
            "read" => Some(Self::Read),
            _ => None,
        }
    }
}

/// A pipeline stage (SEAM-18 §3.12.1). The set is closed; each stage belongs to one direction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Stage {
    /// Write: bytes accepted from the client side.
    Ingest,
    /// Write: transform plan applied (`none` makes no provider call).
    Transform,
    /// Write: staged to the encoded store.
    Stage,
    /// Write: acknowledged durable bytes, counted after the batch's flush returned.
    Durability,
    /// Write: published (guarded metadata transaction).
    Publish,
    /// Write: acknowledged to the client.
    Ack,
    /// Read: resolved to a generation.
    Resolve,
    /// Read: covering extents planned.
    Plan,
    /// Read: range reads completed.
    Read,
    /// Read: verified bytes.
    Verify,
    /// Read: decoded (`none` makes no call).
    Decode,
    /// Read: emitted to the client side.
    Emit,
}

impl Stage {
    /// Every stage, write pipeline first, each in pipeline order.
    pub const ALL: [Stage; 12] = [
        Self::Ingest,
        Self::Transform,
        Self::Stage,
        Self::Durability,
        Self::Publish,
        Self::Ack,
        Self::Resolve,
        Self::Plan,
        Self::Read,
        Self::Verify,
        Self::Decode,
        Self::Emit,
    ];

    /// Wire name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ingest => "ingest",
            Self::Transform => "transform",
            Self::Stage => "stage",
            Self::Durability => "durability",
            Self::Publish => "publish",
            Self::Ack => "ack",
            Self::Resolve => "resolve",
            Self::Plan => "plan",
            Self::Read => "read",
            Self::Verify => "verify",
            Self::Decode => "decode",
            Self::Emit => "emit",
        }
    }

    /// The direction the stage belongs to.
    pub const fn dir(self) -> Dir {
        match self {
            Self::Ingest
            | Self::Transform
            | Self::Stage
            | Self::Durability
            | Self::Publish
            | Self::Ack => Dir::Write,
            Self::Resolve | Self::Plan | Self::Read | Self::Verify | Self::Decode | Self::Emit => {
                Dir::Read
            }
        }
    }

    /// The stage named `name` in direction `dir`. A name of the other direction is refused.
    pub fn parse(dir: Dir, name: &str) -> Result<Self, LineError> {
        let stage = Self::ALL
            .into_iter()
            .find(|s| s.name() == name)
            .ok_or(LineError::UnknownStage)?;
        if stage.dir() == dir {
            Ok(stage)
        } else {
            Err(LineError::StageDirMismatch)
        }
    }
}

/// Saturating conversion of a duration to nanoseconds.
fn nanos(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

/// One stage's meter. Every update is a single `Relaxed` atomic operation on the meter: no allocation, lock or I/O.
#[derive(Debug, Default)]
pub struct StageMeter {
    bytes: AtomicU64,
    ops: AtomicU64,
    busy_ns: AtomicU64,
    wait_in_ns: AtomicU64,
    blocked_out_ns: AtomicU64,
    peak_depth: AtomicU64,
}

impl StageMeter {
    /// A meter at zero.
    pub const fn new() -> Self {
        Self {
            bytes: AtomicU64::new(0),
            ops: AtomicU64::new(0),
            busy_ns: AtomicU64::new(0),
            wait_in_ns: AtomicU64::new(0),
            blocked_out_ns: AtomicU64::new(0),
            peak_depth: AtomicU64::new(0),
        }
    }

    // SEAM-18 INV-TEL-31: hot-path counting is a Relaxed fetch_add on the meter's own slot.
    /// One unit of work: `bytes` logical bytes left the stage after `busy` of work.
    pub fn record(&self, bytes: u64, busy: Duration) {
        self.record_batch(bytes, 1, busy);
    }

    /// `ops` units of work, together `bytes` logical bytes, after `busy` of work.
    pub fn record_batch(&self, bytes: u64, ops: u64, busy: Duration) {
        self.bytes.fetch_add(bytes, Ordering::Relaxed);
        self.ops.fetch_add(ops, Ordering::Relaxed);
        self.busy_ns.fetch_add(nanos(busy), Ordering::Relaxed);
    }

    /// Time starved, waiting for input (the stage upstream is slower).
    pub fn record_wait_in(&self, waited: Duration) {
        self.wait_in_ns.fetch_add(nanos(waited), Ordering::Relaxed);
    }

    /// Time blocked on a full output (the stage downstream is slower).
    pub fn record_blocked_out(&self, blocked: Duration) {
        self.blocked_out_ns
            .fetch_add(nanos(blocked), Ordering::Relaxed);
    }

    /// The current input queue depth; the meter keeps the deepest seen.
    pub fn observe_depth(&self, depth: u64) {
        self.peak_depth.fetch_max(depth, Ordering::Relaxed);
    }

    /// The counters now. Each field is read atomically; the set is not one atomic snapshot, which a cumulative
    /// line does not need.
    pub fn snapshot(&self) -> StageCounters {
        StageCounters {
            bytes: self.bytes.load(Ordering::Relaxed),
            ops: self.ops.load(Ordering::Relaxed),
            busy_ns: self.busy_ns.load(Ordering::Relaxed),
            wait_in_ns: self.wait_in_ns.load(Ordering::Relaxed),
            blocked_out_ns: self.blocked_out_ns.load(Ordering::Relaxed),
            peak_depth: self.peak_depth.load(Ordering::Relaxed),
        }
    }
}

/// A meter's counters at one moment.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StageCounters {
    /// Logical bytes that left the stage (cumulative).
    pub bytes: u64,
    /// Units of work completed (cumulative).
    pub ops: u64,
    /// Time inside the stage's work, ns (cumulative).
    pub busy_ns: u64,
    /// Time starved for input, ns (cumulative).
    pub wait_in_ns: u64,
    /// Time blocked on a full output, ns (cumulative).
    pub blocked_out_ns: u64,
    /// Deepest input queue seen (a level).
    pub peak_depth: u64,
}

/// A run label: `^[a-z0-9][a-z0-9-]{0,63}$`, so the line needs no JSON escaping.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RunLabel(String);

impl RunLabel {
    /// Validates the label.
    pub fn new(s: &str) -> Result<Self, LineError> {
        let ok_rest = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-';
        match s.as_bytes().split_first() {
            Some((first, rest))
                if (first.is_ascii_lowercase() || first.is_ascii_digit())
                    && rest.len() <= 63
                    && rest.iter().all(ok_rest) =>
            {
                Ok(Self(s.to_owned()))
            }
            _ => Err(LineError::BadRun),
        }
    }

    /// The label text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// One `nv-stx.stage-meter.v1` line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StageLine {
    /// The run.
    pub run: RunLabel,
    /// Increases by line within a run.
    pub seq: u64,
    /// Emitter's monotonic time since the run's meters started, ns.
    pub t_ns: u64,
    /// The stage (it carries its direction).
    pub stage: Stage,
    /// The stage's configured worker count.
    pub concurrency: NonZeroU32,
    /// The meter's counters.
    pub counters: StageCounters,
}

impl StageLine {
    /// Appends the canonical line (no newline) to `out`.
    pub fn write(&self, out: &mut String) {
        let c = &self.counters;
        // Writing to a String cannot fail.
        let _ = fmt::Write::write_fmt(
            out,
            format_args!(
                "{{\"schema\":\"{SCHEMA}\",\"run\":\"{}\",\"seq\":{},\"t_ns\":{},\"dir\":\"{}\",\"stage\":\"{}\",\
                 \"concurrency\":{},\"bytes\":{},\"ops\":{},\"busy_ns\":{},\"wait_in_ns\":{},\"blocked_out_ns\":{},\
                 \"peak_depth\":{}}}",
                self.run.as_str(),
                self.seq,
                self.t_ns,
                self.stage.dir().name(),
                self.stage.name(),
                self.concurrency,
                c.bytes,
                c.ops,
                c.busy_ns,
                c.wait_in_ns,
                c.blocked_out_ns,
                c.peak_depth,
            ),
        );
    }
}

/// Why a line was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineError {
    /// Not the canonical form (missing, extra or reordered key, stray character).
    Malformed,
    /// `schema` is not `nv-stx.stage-meter.v1`.
    UnknownSchema,
    /// `run` is not a valid label.
    BadRun,
    /// `dir` is neither `write` nor `read`.
    UnknownDir,
    /// `stage` is not one of the 12 stages.
    UnknownStage,
    /// The stage belongs to the other direction.
    StageDirMismatch,
    /// `concurrency` is 0 or above `u32::MAX`.
    BadConcurrency,
    /// A number is negative, fractional, has a leading zero or exceeds `u64`.
    Number,
}

/// A strict reader of the canonical form.
struct Cursor<'a> {
    rest: &'a str,
}

impl<'a> Cursor<'a> {
    fn lit(&mut self, s: &str) -> Result<(), LineError> {
        self.rest = self.rest.strip_prefix(s).ok_or(LineError::Malformed)?;
        Ok(())
    }

    /// The text up to the next `"`, which is consumed.
    fn string(&mut self) -> Result<&'a str, LineError> {
        let end = self.rest.find('"').ok_or(LineError::Malformed)?;
        let (s, rest) = self.rest.split_at(end);
        self.rest = rest.strip_prefix('"').ok_or(LineError::Malformed)?;
        Ok(s)
    }

    /// A JSON non-negative integer without a fraction, exponent or leading zero, within `u64`.
    fn u64(&mut self) -> Result<u64, LineError> {
        let end = self
            .rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(self.rest.len());
        let (digits, rest) = self.rest.split_at(end);
        let bad_next =
            rest.starts_with(['.', 'e', 'E']) || (digits.is_empty() && rest.starts_with('-'));
        if digits.is_empty() || bad_next || (digits.len() > 1 && digits.starts_with('0')) {
            return Err(if digits.is_empty() && !rest.starts_with('-') {
                LineError::Malformed
            } else {
                LineError::Number
            });
        }
        self.rest = rest;
        digits.parse().map_err(|_| LineError::Number)
    }
}

/// Parses one line in the canonical form the writer produces. Any other form is refused.
pub fn parse_line(line: &str) -> Result<StageLine, LineError> {
    let mut c = Cursor { rest: line };
    c.lit("{\"schema\":\"")?;
    if c.string()? != SCHEMA {
        return Err(LineError::UnknownSchema);
    }
    c.lit(",\"run\":\"")?;
    let run = RunLabel::new(c.string()?)?;
    c.lit(",\"seq\":")?;
    let seq = c.u64()?;
    c.lit(",\"t_ns\":")?;
    let t_ns = c.u64()?;
    c.lit(",\"dir\":\"")?;
    let dir = Dir::parse(c.string()?).ok_or(LineError::UnknownDir)?;
    c.lit(",\"stage\":\"")?;
    let stage = Stage::parse(dir, c.string()?)?;
    c.lit(",\"concurrency\":")?;
    let concurrency = u32::try_from(c.u64()?)
        .ok()
        .and_then(NonZeroU32::new)
        .ok_or(LineError::BadConcurrency)?;
    let mut field = |name: &str| -> Result<u64, LineError> {
        c.lit(name)?;
        c.u64()
    };
    let counters = StageCounters {
        bytes: field(",\"bytes\":")?,
        ops: field(",\"ops\":")?,
        busy_ns: field(",\"busy_ns\":")?,
        wait_in_ns: field(",\"wait_in_ns\":")?,
        blocked_out_ns: field(",\"blocked_out_ns\":")?,
        peak_depth: field(",\"peak_depth\":")?,
    };
    c.lit("}")?;
    if !c.rest.is_empty() {
        return Err(LineError::Malformed);
    }
    Ok(StageLine {
        run,
        seq,
        t_ns,
        stage,
        concurrency,
        counters,
    })
}

/// Why two lines give no interval (NO DATA, SEAM-18 §3.12.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeltaError {
    /// The lines belong to different runs.
    OtherRun,
    /// The lines belong to different stages.
    OtherStage,
    /// `seq` did not increase.
    SeqNotIncreasing,
    /// `t_ns` did not increase.
    TimeNotIncreasing,
    /// A counter went backwards or `peak_depth` dropped: a reset.
    Reset,
    /// `concurrency` changed between the lines.
    ConcurrencyChanged,
}

/// An exact non-negative ratio.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ratio {
    /// Numerator.
    pub num: u128,
    /// Denominator (never 0).
    pub den: u128,
}

impl Ratio {
    /// `num × scale / den`, rounded down; `None` on overflow.
    pub fn scaled(self, scale: u128) -> Option<u128> {
        self.num.checked_mul(scale)?.checked_div(self.den)
    }
}

/// The interval between two lines of one run and stage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StageDelta {
    /// The stage.
    pub stage: Stage,
    /// The stage's worker count.
    pub concurrency: NonZeroU32,
    /// Interval, ns (> 0).
    pub t_ns: u64,
    /// Δ of each counter; `peak_depth` is the later line's level.
    pub counters: StageCounters,
}

impl StageDelta {
    /// Logical bytes per ns over the interval (`scaled(1_000_000_000)` gives bytes/s).
    pub fn rate(&self) -> Ratio {
        Ratio {
            num: u128::from(self.counters.bytes),
            den: u128::from(self.t_ns),
        }
    }

    /// Δbusy / (Δt × concurrency).
    pub fn utilisation(&self) -> Ratio {
        Ratio {
            num: u128::from(self.counters.busy_ns),
            den: u128::from(self.t_ns).saturating_mul(u128::from(self.concurrency.get())),
        }
    }

    /// Δbytes / (Δbusy / concurrency) in bytes per busy ns; `None` when the stage did no work (Δbusy = 0).
    pub fn service_rate(&self) -> Option<Ratio> {
        if self.counters.busy_ns == 0 {
            return None;
        }
        Some(Ratio {
            num: u128::from(self.counters.bytes).saturating_mul(u128::from(self.concurrency.get())),
            den: u128::from(self.counters.busy_ns),
        })
    }
}

/// The interval from `prev` to `next`, or why it is NO DATA.
pub fn delta(prev: &StageLine, next: &StageLine) -> Result<StageDelta, DeltaError> {
    if prev.run != next.run {
        return Err(DeltaError::OtherRun);
    }
    if prev.stage != next.stage {
        return Err(DeltaError::OtherStage);
    }
    if next.seq <= prev.seq {
        return Err(DeltaError::SeqNotIncreasing);
    }
    if prev.concurrency != next.concurrency {
        return Err(DeltaError::ConcurrencyChanged);
    }
    let t_ns = next
        .t_ns
        .checked_sub(prev.t_ns)
        .filter(|d| *d > 0)
        .ok_or(DeltaError::TimeNotIncreasing)?;
    let (a, b) = (&prev.counters, &next.counters);
    let d = |x: u64, y: u64| y.checked_sub(x).ok_or(DeltaError::Reset);
    if b.peak_depth < a.peak_depth {
        return Err(DeltaError::Reset);
    }
    Ok(StageDelta {
        stage: next.stage,
        concurrency: next.concurrency,
        t_ns,
        counters: StageCounters {
            bytes: d(a.bytes, b.bytes)?,
            ops: d(a.ops, b.ops)?,
            busy_ns: d(a.busy_ns, b.busy_ns)?,
            wait_in_ns: d(a.wait_in_ns, b.wait_in_ns)?,
            blocked_out_ns: d(a.blocked_out_ns, b.blocked_out_ns)?,
            peak_depth: b.peak_depth,
        },
    })
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
mod tests {
    use super::*;
    use std::sync::Arc;

    const VALID_WRITE: &str =
        include_str!("../../../schemas/telemetry/fixtures/stage-meter/valid-write.jsonl");
    const VALID_READ: &str =
        include_str!("../../../schemas/telemetry/fixtures/stage-meter/valid-read.jsonl");
    const INVALID: &str =
        include_str!("../../../schemas/telemetry/fixtures/stage-meter/invalid.jsonl");
    const INVALID_EXPECT: &str =
        include_str!("../../../schemas/telemetry/fixtures/stage-meter/invalid.expect.txt");

    fn line(text: &str) -> StageLine {
        parse_line(text).unwrap_or_else(|e| panic!("{e:?}: {text}"))
    }

    #[test]
    fn ct_tel_59_concurrent_records_lose_no_update() {
        let m = Arc::new(StageMeter::new());
        let threads: Vec<_> = (0..8u64)
            .map(|t| {
                let m = Arc::clone(&m);
                std::thread::spawn(move || {
                    for i in 0..10_000u64 {
                        m.record(3, Duration::from_nanos(2));
                        m.record_wait_in(Duration::from_nanos(1));
                        m.record_blocked_out(Duration::from_nanos(5));
                        m.observe_depth(t * 10_000 + i);
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        let s = m.snapshot();
        assert_eq!(
            s,
            StageCounters {
                bytes: 240_000,
                ops: 80_000,
                busy_ns: 160_000,
                wait_in_ns: 80_000,
                blocked_out_ns: 400_000,
                peak_depth: 79_999
            }
        );
        // record_batch counts its ops; a huge duration saturates rather than truncating.
        let m = StageMeter::new();
        m.record_batch(10, 4, Duration::MAX);
        assert_eq!(m.snapshot().ops, 4);
        assert_eq!(m.snapshot().busy_ns, u64::MAX);
        assert_eq!(StageMeter::default().snapshot(), StageCounters::default());
    }

    /// The writer, fed typed values (not the parser's output), reproduces the hand-written golden line.
    #[test]
    fn ct_tel_59_writer_reproduces_the_golden_line() {
        let l = StageLine {
            run: RunLabel::new("t1-put-16m").unwrap(),
            seq: 2,
            t_ns: 1_000_000_000,
            stage: Stage::Durability,
            concurrency: NonZeroU32::new(4).unwrap(),
            counters: StageCounters {
                bytes: 2_147_483_648,
                ops: 128,
                busy_ns: 3_200_000_000,
                wait_in_ns: 500_000_000,
                blocked_out_ns: 0,
                peak_depth: 7,
            },
        };
        let mut out = String::new();
        l.write(&mut out);
        assert_eq!(out, VALID_WRITE.lines().nth(1).unwrap());
    }

    #[test]
    fn ct_tel_59_golden_lines_round_trip_and_are_json() {
        let mut seen = std::collections::BTreeSet::new();
        for text in VALID_WRITE.lines().chain(VALID_READ.lines()) {
            let l = line(text);
            let mut out = String::new();
            l.write(&mut out);
            assert_eq!(out, text);
            let v: serde_json::Value = serde_json::from_str(&out).unwrap();
            assert_eq!(v["bytes"].as_u64(), Some(l.counters.bytes));
            seen.insert(l.stage.name());
        }
        // PRESERVE: every stage writes and parses under its own direction.
        for s in Stage::ALL {
            let l = StageLine {
                run: RunLabel::new("all").unwrap(),
                seq: 1,
                t_ns: 1,
                stage: s,
                concurrency: NonZeroU32::MIN,
                counters: StageCounters::default(),
            };
            let mut out = String::new();
            l.write(&mut out);
            assert_eq!(parse_line(&out), Ok(l));
        }
        assert!(seen.len() >= 8);
    }

    #[test]
    fn ct_tel_59_invalid_golden_lines_are_refused_for_their_reason() {
        let expect: Vec<&str> = INVALID_EXPECT.lines().collect();
        let lines: Vec<&str> = INVALID.lines().collect();
        assert_eq!(lines.len(), expect.len());
        for (text, why) in lines.iter().zip(expect) {
            let want = match why {
                "unknown-stage" => LineError::UnknownStage,
                "wrong-dir" => LineError::StageDirMismatch,
                "missing-key" | "extra-key" => LineError::Malformed,
                "negative" | "fractional" => LineError::Number,
                "wrong-schema" => LineError::UnknownSchema,
                "concurrency-0" => LineError::BadConcurrency,
                "bad-run" => LineError::BadRun,
                other => panic!("no expectation for {other}"),
            };
            assert_eq!(parse_line(text), Err(want), "{why}");
        }
    }

    #[test]
    fn ct_tel_59_parser_refuses_other_forms() {
        let good = VALID_WRITE.lines().next().unwrap();
        assert!(parse_line(good).is_ok());
        for (bad, want) in [
            (good.replace("\"seq\":1", "\"seq\":01"), LineError::Number),
            (good.replace("\"seq\":1", "\"seq\":1e3"), LineError::Number),
            (
                good.replace("\"seq\":1", "\"seq\":18446744073709551616"),
                LineError::Number,
            ),
            (
                good.replace("\"dir\":\"write\"", "\"dir\":\"both\""),
                LineError::UnknownDir,
            ),
            (
                good.replace("\"concurrency\":2", "\"concurrency\":4294967296"),
                LineError::BadConcurrency,
            ),
            (format!("{good} "), LineError::Malformed),
            (good.replace(",\"seq\"", ", \"seq\""), LineError::Malformed),
            (String::new(), LineError::Malformed),
        ] {
            assert_eq!(parse_line(&bad), Err(want), "{bad}");
        }
        assert_eq!(RunLabel::new(&"a".repeat(64)).map(|r| r.0.len()), Ok(64));
        assert_eq!(RunLabel::new(&"a".repeat(65)), Err(LineError::BadRun));
        assert_eq!(RunLabel::new("-a"), Err(LineError::BadRun));
    }

    /// Expected figures computed by hand (python3 -c) from the golden lines: durability Δbytes 2 GiB over 1 s with
    /// 4 workers busy 3.2 s; ingest Δbytes 4 GiB over 1 s with 2 workers busy 0.9 s.
    #[test]
    fn ct_tel_59_delta_gives_rate_utilisation_and_service_rate() {
        let l: Vec<StageLine> = VALID_WRITE.lines().map(line).collect();
        let dur = delta(&l[1], &l[3]).unwrap();
        assert_eq!(dur.t_ns, 1_000_000_000);
        assert_eq!(dur.rate().scaled(1_000_000_000), Some(2_147_483_648));
        assert_eq!(dur.utilisation().scaled(1000), Some(800));
        assert_eq!(
            dur.service_rate().and_then(|r| r.scaled(1_000_000_000)),
            Some(2_684_354_560)
        );
        assert_eq!(dur.counters.wait_in_ns, 400_000_000);
        assert_eq!(dur.counters.blocked_out_ns, 100_000_000);
        assert_eq!(dur.counters.peak_depth, 9);
        let ing = delta(&l[0], &l[2]).unwrap();
        assert_eq!(ing.rate().scaled(1_000_000_000), Some(4_294_967_296));
        assert_eq!(ing.utilisation().scaled(1000), Some(450));
        assert_eq!(
            ing.service_rate().and_then(|r| r.scaled(1_000_000_000)),
            Some(9_544_371_768)
        );
        // No work in the interval: no service rate.
        let mut idle = l[3].clone();
        idle.seq = 9;
        idle.t_ns = 3_000_000_000;
        assert_eq!(delta(&l[3], &idle).unwrap().service_rate(), None);
    }

    #[test]
    fn ct_tel_59_delta_refuses_no_data_intervals() {
        let l: Vec<StageLine> = VALID_WRITE.lines().map(line).collect();
        let (a, b) = (&l[1], &l[3]);
        assert_eq!(delta(a, &l[2]), Err(DeltaError::OtherStage));
        let mut x = b.clone();
        x.run = RunLabel::new("other").unwrap();
        assert_eq!(delta(a, &x), Err(DeltaError::OtherRun));
        let mut x = b.clone();
        x.seq = a.seq;
        assert_eq!(delta(a, &x), Err(DeltaError::SeqNotIncreasing));
        let mut x = b.clone();
        x.t_ns = a.t_ns;
        assert_eq!(delta(a, &x), Err(DeltaError::TimeNotIncreasing));
        let mut x = b.clone();
        x.counters.bytes = a.counters.bytes - 1;
        assert_eq!(delta(a, &x), Err(DeltaError::Reset));
        let mut x = b.clone();
        x.counters.blocked_out_ns = 0;
        x.counters.wait_in_ns = 0;
        assert_eq!(delta(a, &x), Err(DeltaError::Reset));
        let mut x = b.clone();
        x.counters.peak_depth = a.counters.peak_depth - 1;
        assert_eq!(delta(a, &x), Err(DeltaError::Reset));
        let mut x = b.clone();
        x.concurrency = NonZeroU32::new(8).unwrap();
        assert_eq!(delta(a, &x), Err(DeltaError::ConcurrencyChanged));
        // PRESERVE: the untouched pair is a valid interval.
        assert!(delta(a, b).is_ok());
    }
}
