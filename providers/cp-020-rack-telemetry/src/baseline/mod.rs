//! The pure core of the reliable 1 Hz baseline (SEAM-18 §3.21; WP-D3-21 slice 1, promoted from the WP-M0-14
//! prototype `examples/baseline_proto.rs`).
//!
//! - Intake takes NVTC checkpoints only (layout SEAM-18 §3.20; [`Baseline::ingest`], ruling R1). There is no NVTB or
//!   NVTF path, so no datagram can feed a baseline; bytes that do not decode as NVTC are counted and change nothing
//!   else. The provider's nvpv/1 `checkpoint` method (host-local) and the collectors' `cp020.telemetry.checkpoint`
//!   listener (`crate::intake`, which calls that method) both feed this one intake.
//! - Interval `k` closes at `interval_end + 400 ms` ([`Baseline::close_due`], ruling R2). Every instant comes from the
//!   caller: the core reads no clock. The first accepted checkpoint anchors the schedule: its interval ends at its
//!   arrival, and interval `k` ends `k - k0` periods later.
//! - Each (tenant, namespace) scope has its own replay ring, capped at 60 intervals and 4 MiB ([`replay`], ruling R3).
//! - A cursor resumes or resets ([`Baseline::resume`], rulings R4 and R5). A reset is a typed outcome, not an error.
//!
//! Slice-1 limits: no lease, assignment or topology check (a later slice), subset completeness is not checked (each
//! `(collector, subset)` counts once), and intervals close only when the caller calls in (the provider does so at
//! every dispatch).

pub mod cursor;
pub mod interval;
pub mod replay;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use aws_lc_rs::hmac;
use nv_stx_telemetry::live::frames::NvtcFrame;

pub use interval::{Completeness, Edge, View};

/// One (tenant, namespace) scope: the raw SEAM-02 ID bytes of an NVTC section (layout SEAM-18 §3.20).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Scope {
    /// `TenantId` bytes.
    pub tenant: [u8; 16],
    /// `NamespaceId` bytes.
    pub namespace: [u8; 16],
}

impl Scope {
    /// A namespace scope has a non-zero tenant and a non-zero namespace. System scope (both zero) and half-zero
    /// sections have no ring: no resume can name them.
    #[must_use]
    pub fn is_namespace_scope(&self) -> bool {
        self.tenant != [0; 16] && self.namespace != [0; 16]
    }
}

// SEAM-18 INV-TEL-26: every piece of baseline state that input can grow is bounded, and input over a bound is refused
// and counted before any state changes, never silently dropped. The limits live here, in one place.

/// Intervals a ring keeps, and how long an idle collector or counter series is kept: 60, so 60 s at 1 Hz [ARCH]
/// (MVP §16 L1169).
pub const RING_INTERVALS: u64 = 60;
/// Encoded bytes a ring keeps: 4 MiB [PROPOSED] (SEAM-18 §3.21).
pub const RING_BYTES: usize = 4 * 1024 * 1024;
/// The highest `checkpoint_seq` accepted: `u64::MAX - 2^32`, leaving 2^32 intervals (about 136 years at 1 Hz) of
/// headroom so interval arithmetic never reaches `u64::MAX`.
pub const MAX_INTERVAL: u64 = u64::MAX - (1 << 32);
/// Checkpoints that may wait for their interval to close.
pub const MAX_PENDING: usize = 4096;
/// Encoded bytes of the checkpoints waiting, in total: 64 MiB.
pub const MAX_PENDING_BYTES: usize = 64 * 1024 * 1024;
/// Cumulative counter series (scope, producer, counter key) held, in total.
pub const MAX_COUNTER_SERIES: usize = 65_536;
/// Collectors expected in one scope.
pub const MAX_COLLECTORS_PER_SCOPE: usize = 1024;
/// Collectors expected across all scopes.
pub const MAX_COLLECTORS: usize = 65_536;
/// Scopes the baseline holds rings for.
pub const MAX_SCOPES: usize = 1024;

/// The baseline's limits. The defaults are the constants above.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaselineConfig {
    /// The interval length: one second [ARCH] (SEAM-18 §3.21).
    pub period: Duration,
    /// The collection deadline after an interval's end: 400 ms (SEAM-18 §3.21).
    pub close_after: Duration,
    /// Intervals a ring keeps ([`RING_INTERVALS`]); also the idle time after which a collector or counter series is
    /// dropped, and the most intervals one [`Baseline::close_due`] closes.
    pub ring_intervals: u64,
    /// Encoded bytes a ring keeps ([`RING_BYTES`]).
    pub ring_bytes: usize,
    /// Checkpoints that may wait ([`MAX_PENDING`]).
    pub max_pending: usize,
    /// Encoded bytes that may wait ([`MAX_PENDING_BYTES`]).
    pub max_pending_bytes: usize,
    /// Counter series held ([`MAX_COUNTER_SERIES`]).
    pub max_counter_series: usize,
    /// Collectors per scope ([`MAX_COLLECTORS_PER_SCOPE`]).
    pub max_collectors_per_scope: usize,
    /// Collectors in total ([`MAX_COLLECTORS`]).
    pub max_collectors: usize,
    /// Scopes ([`MAX_SCOPES`]).
    pub max_scopes: usize,
}

impl Default for BaselineConfig {
    fn default() -> Self {
        Self {
            period: Duration::from_secs(1),
            close_after: Duration::from_millis(400),
            ring_intervals: RING_INTERVALS,
            ring_bytes: RING_BYTES,
            max_pending: MAX_PENDING,
            max_pending_bytes: MAX_PENDING_BYTES,
            max_counter_series: MAX_COUNTER_SERIES,
            max_collectors_per_scope: MAX_COLLECTORS_PER_SCOPE,
            max_collectors: MAX_COLLECTORS,
            max_scopes: MAX_SCOPES,
        }
    }
}

/// Why a checkpoint was refused. A refused checkpoint changes nothing but the counters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The bytes do not decode as an NVTC frame. `fast_frame` is set when they carry an NVTB or NVTF magic: a
    /// datagram-path frame is never baseline input.
    NotNvtc {
        /// The bytes start with the NVTB or NVTF magic.
        fast_frame: bool,
    },
    /// The checkpoint names an interval more than one ring window after the next one to close.
    OutOfWindow,
    /// The checkpoint names an interval above [`MAX_INTERVAL`].
    IntervalTooHigh,
    /// [`BaselineConfig::max_pending`] checkpoints are already waiting.
    Full,
    /// Taking it would put more than [`BaselineConfig::max_pending_bytes`] bytes in the pending queue.
    PendingBytes,
    /// Taking it could hold more than [`BaselineConfig::max_counter_series`] counter series.
    CounterSeries,
    /// Taking it would expect more than [`BaselineConfig::max_collectors_per_scope`] collectors in a scope or
    /// [`BaselineConfig::max_collectors`] in total.
    Collectors,
}

/// What an accepted checkpoint did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ingested {
    /// Namespace-scope sections queued.
    pub sections: usize,
    /// Sections ignored: system or half-zero scope, or a new scope over [`BaselineConfig::max_scopes`].
    pub ignored_sections: usize,
}

/// Counters of everything the baseline refused, ignored or did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    /// Checkpoints accepted.
    pub accepted: u64,
    /// Inputs that did not decode as NVTC (fast frames included).
    pub refused_not_nvtc: u64,
    /// Of those, inputs carrying an NVTB or NVTF magic.
    pub refused_fast_frames: u64,
    /// Checkpoints refused over a limit: interval range or window, pending count or bytes, collectors, series.
    pub refused_limits: u64,
    /// Sections ignored at intake.
    pub ignored_sections: u64,
    /// Late checkpoints applied to cumulative state only.
    pub late_applied: u64,
    /// Intervals closed.
    pub closed_intervals: u64,
    /// Intervals skipped without a view because more than a ring window was due at once.
    pub skipped_intervals: u64,
}

/// The outcome of a resume (ruling R5: a reset is an outcome, not an error).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Resume {
    /// The entries after the cursor, oldest first.
    Resumed {
        /// The `[from_seq, to_seq]` the scope's ring actually holds; `None` when it holds nothing.
        retained: Option<(u64, u64)>,
        /// Entries whose seq is at or after the cursor's.
        entries: Vec<Arc<View>>,
        /// The cursor to resume from next time.
        next_cursor: String,
    },
    /// The caller needs a new snapshot.
    Reset(ResetReason),
}

/// Why a cursor reset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResetReason {
    /// Entries after the cursor were dropped from the ring.
    Expired,
    /// The cursor is malformed, from another epoch, for another scope, or from the future.
    SnapshotRequired,
}

impl ResetReason {
    /// The wire name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Expired => "expired",
            Self::SnapshotRequired => "snapshot_required",
        }
    }
}

const NVTB_MAGIC: &[u8; 4] = b"NVTB";
const NVTF_MAGIC: &[u8; 4] = b"NVTF";

/// The baseline: rings per scope, the interval closer and the cursor key of one epoch.
pub struct Baseline {
    key: hmac::Key,
    epoch: u64,
    cfg: BaselineConfig,
    closer: interval::Closer,
    rings: HashMap<Scope, replay::Ring>,
    /// The first accepted checkpoint's interval and the instant its interval is taken to end.
    anchor: Option<(u64, Instant)>,
    /// The next interval to close; 0 before the anchor.
    next_k: u64,
    counters: Counters,
}

impl std::fmt::Debug for Baseline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // the key is never printed
        f.debug_struct("Baseline")
            .field("epoch", &self.epoch)
            .field("scopes", &self.rings.len())
            .field("next_k", &self.next_k)
            .field("counters", &self.counters)
            .finish_non_exhaustive()
    }
}

impl Baseline {
    /// A baseline of `epoch` whose cursors are tagged with HMAC-SHA-256 under `key`. The provider draws both fresh
    /// at every start (ruling R9), so every cursor of a previous process resets.
    #[must_use]
    pub fn new(key: &[u8], epoch: u64, cfg: BaselineConfig) -> Self {
        let closer = interval::Closer::new(cfg.max_counter_series, cfg.ring_intervals);
        Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, key),
            epoch,
            cfg,
            closer,
            rings: HashMap::new(),
            anchor: None,
            next_k: 0,
            counters: Counters::default(),
        }
    }

    /// The epoch.
    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// The counters.
    #[must_use]
    pub fn counters(&self) -> Counters {
        self.counters
    }

    /// The next interval to close (0 before the first checkpoint).
    #[must_use]
    pub fn next_interval(&self) -> u64 {
        self.next_k
    }

    /// Checkpoints waiting for their interval.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.closer.pending()
    }

    /// The `[from_seq, to_seq]` `scope`'s ring holds.
    #[must_use]
    pub fn retained(&self, scope: &Scope) -> Option<(u64, u64)> {
        self.rings.get(scope).and_then(replay::Ring::range)
    }

    /// The encoded bytes `scope`'s ring holds.
    #[must_use]
    pub fn ring_bytes(&self, scope: &Scope) -> usize {
        self.rings.get(scope).map_or(0, replay::Ring::bytes)
    }

    /// The cursor naming `seq` as the first entry of `scope` its holder has not received.
    #[must_use]
    pub fn cursor(&self, scope: &Scope, seq: u64) -> String {
        cursor::encode(
            self.epoch,
            seq,
            &cursor::scope_tag(&self.key, scope, self.epoch),
        )
    }

    /// Takes one checkpoint that arrived at `now`.
    ///
    /// # Errors
    /// [`Refused`]; a refused input changes only the counters.
    pub fn ingest(&mut self, bytes: &[u8], now: Instant) -> Result<Ingested, Refused> {
        // SEAM-18 INV-TEL-23: checkpoint-only intake; the only decoder here is NVTC's, so no NVTB or NVTF frame
        // (a datagram) can ever feed the baseline
        let frame = match NvtcFrame::decode(bytes) {
            Ok(f) => f,
            Err(_) => {
                let fast = bytes
                    .get(..4)
                    .is_some_and(|m| m == NVTB_MAGIC || m == NVTF_MAGIC);
                self.counters.refused_not_nvtc = self.counters.refused_not_nvtc.saturating_add(1);
                if fast {
                    self.counters.refused_fast_frames =
                        self.counters.refused_fast_frames.saturating_add(1);
                }
                return Err(Refused::NotNvtc { fast_frame: fast });
            }
        };
        // SEAM-18 INV-TEL-26: every bound is checked before any state changes; a refusal is counted, never silent
        if frame.checkpoint_seq > MAX_INTERVAL {
            return Err(self.refuse(Refused::IntervalTooHigh));
        }
        let horizon = self.anchor.map_or(frame.checkpoint_seq, |_| {
            self.next_k.saturating_add(self.cfg.ring_intervals)
        });
        if frame.checkpoint_seq > horizon {
            return Err(self.refuse(Refused::OutOfWindow));
        }
        if self.closer.pending() >= self.cfg.max_pending {
            return Err(self.refuse(Refused::Full));
        }
        if self.closer.pending_bytes().saturating_add(bytes.len()) > self.cfg.max_pending_bytes {
            return Err(self.refuse(Refused::PendingBytes));
        }
        let mut scopes = Vec::with_capacity(frame.sections.len());
        let mut ignored = 0usize;
        let mut new_scopes = 0usize;
        for s in &frame.sections {
            let scope = Scope {
                tenant: s.tenant_id,
                namespace: s.namespace_id,
            };
            let known = self.closer.knows(&scope) || scopes.contains(&scope);
            let room = self.closer.scopes().saturating_add(new_scopes) < self.cfg.max_scopes;
            if !scope.is_namespace_scope() || (!known && !room) {
                ignored = ignored.saturating_add(1);
                continue;
            }
            if !known {
                new_scopes = new_scopes.saturating_add(1);
            }
            if !scopes.contains(&scope) {
                scopes.push(scope);
            }
        }
        let mut new_collectors = 0usize;
        for s in &scopes {
            if !self.closer.is_expected(s, &frame.collector_id) {
                if self.closer.collectors_in(s) >= self.cfg.max_collectors_per_scope {
                    return Err(self.refuse(Refused::Collectors));
                }
                new_collectors = new_collectors.saturating_add(1);
            }
        }
        if self.closer.collectors().saturating_add(new_collectors) > self.cfg.max_collectors {
            return Err(self.refuse(Refused::Collectors));
        }
        let new_series = self.closer.new_series(&frame, &scopes);
        if self.closer.reserved_series().saturating_add(new_series) > self.cfg.max_counter_series {
            return Err(self.refuse(Refused::CounterSeries));
        }
        if self.anchor.is_none() {
            self.anchor = Some((frame.checkpoint_seq, now));
            self.next_k = frame.checkpoint_seq;
        }
        self.counters.accepted = self.counters.accepted.saturating_add(1);
        self.counters.ignored_sections = self
            .counters
            .ignored_sections
            .saturating_add(u64::try_from(ignored).unwrap_or(u64::MAX));
        let sections = frame.sections.len().saturating_sub(ignored);
        self.closer
            .queue(frame, now, &scopes, bytes.len(), new_series);
        Ok(Ingested {
            sections,
            ignored_sections: ignored,
        })
    }

    /// Counts a limit refusal and returns it.
    fn refuse(&mut self, r: Refused) -> Refused {
        self.counters.refused_limits = self.counters.refused_limits.saturating_add(1);
        r
    }

    /// Encoded bytes of the checkpoints waiting.
    #[must_use]
    pub fn pending_bytes(&self) -> usize {
        self.closer.pending_bytes()
    }

    /// Counter series held.
    #[must_use]
    pub fn counter_series(&self) -> usize {
        self.closer.series()
    }

    /// Collectors expected, over all scopes.
    #[must_use]
    pub fn collectors(&self) -> usize {
        self.closer.collectors()
    }

    /// The collection deadline of interval `k` (at or after the anchor).
    fn deadline(&self, k: u64) -> Option<Instant> {
        let (k0, t0) = self.anchor?;
        let periods = u32::try_from(k.checked_sub(k0)?).ok()?;
        t0.checked_add(self.cfg.period.checked_mul(periods)?)?
            .checked_add(self.cfg.close_after)
    }

    /// Closes every interval whose collection deadline is at or before `now`, in order, and returns how many it
    /// closed. When more than a ring window is due at once (an idle baseline), the older intervals are skipped and
    /// counted: no ring could hold their views, so a cursor behind them resets as `expired`.
    pub fn close_due(&mut self, now: Instant) -> u64 {
        let Some((k0, t0)) = self.anchor else {
            return 0;
        };
        let Some(elapsed) = t0
            .checked_add(self.cfg.close_after)
            .and_then(|first| now.checked_duration_since(first))
        else {
            return 0;
        };
        let period = self.cfg.period.as_nanos().max(1);
        let due = u64::try_from(elapsed.as_nanos() / period).unwrap_or(u64::MAX);
        // never u64::MAX: `next_k` must always be able to pass `last_due`, so the loop below ends
        let last_due = k0.saturating_add(due).min(u64::MAX - 1);
        if last_due < self.next_k {
            return 0;
        }
        let window = self.cfg.ring_intervals.max(1);
        let first = last_due.saturating_sub(window - 1);
        if first > self.next_k {
            self.counters.skipped_intervals = self
                .counters
                .skipped_intervals
                .saturating_add(first - self.next_k);
            for ring in self.rings.values_mut() {
                ring.mark_skipped(first - 1);
            }
            self.next_k = first;
        }
        let mut closed = 0u64;
        // at most `window` iterations: `next_k` starts at or after `last_due - window + 1` and grows by one each time
        while self.next_k <= last_due {
            let k = self.next_k;
            let Some(deadline) = self.deadline(k) else {
                break;
            };
            let out = self.closer.close(k, deadline);
            self.counters.late_applied =
                self.counters.late_applied.saturating_add(out.late_applied);
            for (scope, view) in out.views {
                // SEAM-18 INV-TEL-09: one ring per scope; a view enters only its own scope's ring
                self.rings
                    .entry(scope)
                    .or_insert_with(|| {
                        replay::Ring::new(self.cfg.ring_intervals, self.cfg.ring_bytes)
                    })
                    .push(view);
            }
            self.counters.closed_intervals = self.counters.closed_intervals.saturating_add(1);
            closed = closed.saturating_add(1);
            let Some(next) = k.checked_add(1) else {
                break;
            };
            self.next_k = next;
        }
        if closed > 0 {
            // SEAM-18 INV-TEL-26: collectors and counter series idle for a ring window are dropped
            self.closer
                .prune(self.next_k.saturating_sub(1), self.cfg.ring_intervals);
        }
        closed
    }

    /// Resumes `scope` from `cursor` (`None`: from the oldest retained entry).
    ///
    /// `scope` comes from the caller's authorization, never from the cursor. The cursor only proves it was issued
    /// for this scope in this epoch; anything else is a reset.
    #[must_use]
    pub fn resume(&self, scope: &Scope, cursor: Option<&str>) -> Resume {
        let ring = self.rings.get(scope);
        let from = match cursor {
            None => 0,
            Some(text) => {
                // SEAM-18 INV-TEL-26: a malformed, foreign or future cursor is a reset, never a silent restart
                let Some(c) = cursor::decode(text) else {
                    return Resume::Reset(ResetReason::SnapshotRequired);
                };
                if c.epoch != self.epoch {
                    return Resume::Reset(ResetReason::SnapshotRequired);
                }
                // SEAM-18 INV-TEL-27: the cursor is not authorization; its tag must match the caller's own scope
                let tag = cursor::scope_tag(&self.key, scope, self.epoch);
                if !cursor::tags_equal(&c.tag, &tag) {
                    return Resume::Reset(ResetReason::SnapshotRequired);
                }
                if c.seq > self.next_k {
                    return Resume::Reset(ResetReason::SnapshotRequired);
                }
                // SEAM-18 INV-TEL-26: entries after the cursor were dropped: reset, never a silent skip
                if ring
                    .and_then(replay::Ring::evicted_through)
                    .is_some_and(|e| e >= c.seq)
                {
                    return Resume::Reset(ResetReason::Expired);
                }
                c.seq
            }
        };
        Resume::Resumed {
            retained: ring.and_then(replay::Ring::range),
            entries: ring.map(|r| r.since(from)).unwrap_or_default(),
            // every interval below next_k is closed and final, so the holder has all of them after this answer
            next_cursor: self.cursor(scope, self.next_k),
        }
    }
}
