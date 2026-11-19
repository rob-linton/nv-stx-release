//! WP-D2-04 task 7 (S3.4): the broker's plugin-work counters (SEAM-16 §3.25; SEAM-25 §3.9, §9 DEV-2 "broker
//! `MeterCounterSet` series populated and sealed, metering disabled"). The lb's `LbRelay` producer
//! (`nv-stx-lb::pipeline::metering`, S4.20) is the pattern: the same counter set, cadence, disabled path and log line,
//! for an `ExtensionHost` producer.
//!
//! - [`PluginMeters`] owns one `nv-stx-billing` [`MeterCounterSet`]. [`PluginMeters::record`] counts one admitted
//!   invocation into the series `(namespace, bucket, binding principal, binding, binding_generation)` with meters
//!   `plugin.invocations` (0x0030, one per invocation), `plugin.cpu_ms` (0x0031), `plugin.output_bytes` (0x0032) and
//!   `plugin.egress_bytes` (0x0033). A zero amount adds nothing (no empty series).
//! - Only what the broker observed is counted ([`InvocationUsage`]): its fields are set only inside this crate, by the
//!   broker session, from the derived output it staged and the egress bodies it sent. A worker's own figures (its
//!   metrics, its claims) never reach it (SEAM-16 INV-EXT-61, SEAM-25 INV-BIL-25).
//! - The series' namespace, binding and generation come from the supervisor's worker key, its bucket and principal from
//!   the kernel's request context or the committed event the broker read ([`InvocationCharge`]), never from a worker.
//!
//! Owner rulings (SEAM-25 and SEAM-18 owner nv-stx3), as the lb applies them:
//! - B1: metering stays disabled (`metering_enabled = false`, SEAM-25 §3.22.4). The broker has no append path: every
//!   sealed checkpoint is logged, then released by `discard_unappended`, never `acknowledge` (INV-BIL-31). The disabled
//!   range is a `metering-disabled` gap.
//! - B2: no producer without an installed `ProducerId`: [`PluginMeters::new`] takes it from its caller, never derives
//!   it; a host with no assignment builds no `PluginMeters` and counts nothing.
//! - B3: while disabled, a full reserve forces one seal per period; an add that still fails is logged (rate-limited)
//!   and never refuses the invocation.
//! - B4: `seq` is per (producer, epoch, namespace), from 1; an idle namespace gets no checkpoint (the counter set's).
//! - B5: cuts every [`CHECKPOINT_PERIOD_MS`]. The extension host has no qualified time source, so it cuts on monotonic
//!   time with `time_quality = unqualified`; `topology_generation` is generation 1 (SEAM-11 OD-TOP-04, as the lb).
//! - B6 (SEAM-18): one INFO line per sealed checkpoint at namespace scope: kind, index, boot_seq, reset_seen, seq,
//!   parts, series count and byte length. No bucket, principal, binding or series value, and never payload bytes.

use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

use nv_stx_billing::evidence::EvidenceError;
use nv_stx_billing::ledger::PrincipalRef;
use nv_stx_billing::meter::MeterOrdinal;
use nv_stx_billing::producer::{
    CHECKPOINT_PERIOD_MS, CheckpointBoundary, CounterLimits, MeterCounterSet, Producer,
    ProducerEpoch, ProducerId, ProducerKind, SealedCheckpoint, SeriesKey,
};
use nv_stx_types::id::{BindingId, BucketId, NamespaceId, PrincipalId};

/// `plugin.invocations` (SEAM-25 §3.6).
pub const PLUGIN_INVOCATIONS: MeterOrdinal = MeterOrdinal(0x0030);
/// `plugin.cpu_ms`.
pub const PLUGIN_CPU_MS: MeterOrdinal = MeterOrdinal(0x0031);
/// `plugin.output_bytes`.
pub const PLUGIN_OUTPUT_BYTES: MeterOrdinal = MeterOrdinal(0x0032);
/// `plugin.egress_bytes`.
pub const PLUGIN_EGRESS_BYTES: MeterOrdinal = MeterOrdinal(0x0033);
/// SEAM-11 OD-TOP-04: no cluster topology counter yet; generation 1, as the lb's installed view.
pub const TOPOLOGY_GENERATION: u64 = 1;
/// SEAM-06 `TimeQuality::Unqualified` (code 2): the host cuts on monotonic time (B5).
const TIME_UNQUALIFIED: u32 = 2;

/// What the broker itself observed of one invocation. Only this crate sets the fields (the broker session), so no
/// worker, plugin or caller outside the broker can put a figure here (SEAM-16 INV-EXT-61).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InvocationUsage {
    /// CPU milliseconds the broker measured.
    pub(crate) cpu_ms: u64,
    /// Bytes of the derived output the broker staged (`finish_output`).
    pub(crate) output_bytes: u64,
    /// Body bytes the broker sent for the worker through its egress and got an answer to (`egress_request`).
    pub(crate) egress_bytes: u64,
}

impl InvocationUsage {
    /// CPU milliseconds the broker measured.
    // DESIGN: always 0 for now. The broker does not yet read the worker's CPU time (owed: the unit's cgroup
    // `cpu.stat` `usage_usec`, or `/proc/<pid>/stat` for a local worker, read before and after the invocation). Until
    // then `plugin.cpu_ms` stays empty; a worker's own figure is never used in its place.
    pub const fn cpu_ms(&self) -> u64 {
        self.cpu_ms
    }

    /// Bytes of the derived output the broker staged.
    pub const fn output_bytes(&self) -> u64 {
        self.output_bytes
    }

    /// Body bytes the broker sent through its egress.
    pub const fn egress_bytes(&self) -> u64 {
        self.egress_bytes
    }
}

/// The attribution the caller holds for one invocation, beside the worker key's namespace and binding: the bucket
/// and principal from the kernel's request context, or from the committed event the broker read. Never from a worker.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InvocationCharge {
    /// The bucket the invocation runs for (the binding's bucket).
    pub bucket: Option<BucketId>,
    /// The principal charged for the binding's work (the invoking principal); `None` attributes to `Anonymous`.
    // DESIGN: stands in for SEAM-25 `ChargeTo::BindingPrincipal` (meters 0x0030-0x0033) pending
    // `PluginBinding.created_by` (nv-stx6, S2.7 chain after #2394; PluginBinding v1 records no principal). Until then
    // the series carry SEAM-14 §3.16's `InvocationGrant.principal`, the invoking principal (SEAM-25's
    // `AuthenticatedActor`): the request's verified principal, or the source version's owner for an `object.committed`
    // job. Metering is off: nothing is billed.
    pub principal: Option<PrincipalId>,
}

/// One series' attribution (SEAM-16 §3.25): `(namespace, bucket, binding principal, binding, binding_generation)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PluginSeries {
    /// The binding's namespace.
    pub namespace: NamespaceId,
    /// The binding's bucket.
    pub bucket: Option<BucketId>,
    /// The principal charged.
    pub principal: PrincipalRef,
    /// The binding.
    pub binding: BindingId,
    /// Its generation (≥ 1).
    pub generation: u64,
}

impl PluginSeries {
    /// The series of an invocation on the worker for `(namespace, binding, generation)`, the broker's own worker key,
    /// with `charge`. `None` when the key names no namespace (a fixed development key), no binding or generation 0:
    /// such an invocation has no series to charge and is not counted.
    pub fn of(
        namespace: Option<[u8; 16]>,
        binding: [u8; 16],
        generation: u64,
        charge: &InvocationCharge,
    ) -> Option<Self> {
        if generation == 0 {
            return None;
        }
        Some(PluginSeries {
            namespace: NamespaceId::from_bytes(namespace?).ok()?,
            bucket: charge.bucket,
            principal: charge
                .principal
                .map_or(PrincipalRef::Anonymous, PrincipalRef::Principal),
            binding: BindingId::from_bytes(binding).ok()?,
            generation,
        })
    }

    fn key(&self, meter: MeterOrdinal) -> SeriesKey {
        SeriesKey {
            namespace: self.namespace,
            bucket: self.bucket,
            principal: self.principal,
            binding: Some((self.binding, self.generation)),
            meter,
        }
    }
}

/// Cut bookkeeping.
#[derive(Debug)]
struct Cut {
    interval_start_ms: i64,
    last_monotonic_ms: u64,
    drained: bool,
}

/// The stop signal of the period task.
type Stop = Arc<(Mutex<bool>, Condvar)>;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The broker's `ExtensionHost` producer (module documentation).
#[derive(Debug)]
pub struct PluginMeters {
    set: MeterCounterSet,
    reset_seen: bool,
    origin: Instant,
    cut: Mutex<Cut>,
    /// A forced seal already ran in this period (B3).
    forced: AtomicBool,
    /// Adds refused after a forced seal (B3), for the rate-limited warning.
    refused: AtomicU64,
    /// The `final` checkpoints are sealed (the drain ran): no later add can reach a checkpoint of this epoch.
    sealed_final: AtomicBool,
    /// Invocations refused because they came after the `final` seal, for their warning.
    after_final: AtomicU64,
    stop: Stop,
}

impl PluginMeters {
    /// The producer with the installed `ProducerId` `id` and index `index` at `epoch` (SEAM-18 `ProducerEpoch`, from
    /// the host's durable boot counter); `reset_seen` when that counter was reset (B2).
    ///
    /// # Errors
    /// The counter set refuses the producer (an all-zero epoch).
    pub fn new(
        id: ProducerId,
        index: u16,
        epoch: ProducerEpoch,
        reset_seen: bool,
    ) -> Result<Self, EvidenceError> {
        let producer = Producer {
            id,
            kind: ProducerKind::ExtensionHost,
            index,
            epoch,
        };
        let set = MeterCounterSet::new(producer, CounterLimits::DEFAULT)?;
        let me = PluginMeters {
            set,
            reset_seen,
            origin: Instant::now(),
            cut: Mutex::new(Cut {
                interval_start_ms: 0,
                last_monotonic_ms: 0,
                drained: false,
            }),
            forced: AtomicBool::new(false),
            refused: AtomicU64::new(0),
            sealed_final: AtomicBool::new(false),
            after_final: AtomicU64::new(0),
            stop: Arc::new((Mutex::new(false), Condvar::new())),
        };
        let now = me.now_ms();
        lock(&me.cut).interval_start_ms = align(now);
        tracing::info!(
            scope = "node",
            producer_kind = "ExtensionHost",
            producer_index = index,
            boot_seq = epoch.boot_seq,
            reset_seen,
            time_quality = TIME_UNQUALIFIED,
            "broker metering: producer started (checkpoints are sealed and inspected, not appended)"
        );
        Ok(me)
    }

    /// The counter table (inspection: tests and the bed).
    pub fn counters(&self) -> &MeterCounterSet {
        &self.set
    }

    fn monotonic_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Now, on the producer's monotonic time (B5).
    fn now_ms(&self) -> i64 {
        i64::try_from(self.monotonic_ms()).unwrap_or(i64::MAX)
    }

    /// Counts one admitted invocation of `series` with what the broker observed of it, `usage`. Never refuses: a
    /// count that cannot be kept is logged (B3).
    pub fn record(&self, series: &PluginSeries, usage: InvocationUsage) {
        if self.sealed_final.load(Ordering::Acquire) {
            // SEAM-25 INV-BIL-04: an invocation after the `final` seal would reach no checkpoint; it is logged, never
            // lost silently (node scope: the running total only, no namespace, binding or series value)
            let dropped = self
                .after_final
                .fetch_add(1, Ordering::Relaxed)
                .saturating_add(1);
            tracing::warn!(
                scope = "node",
                producer_kind = "ExtensionHost",
                dropped = 1u64,
                dropped_total = dropped,
                "broker metering: an invocation ended after the final checkpoint was sealed; it was not counted"
            );
            return;
        }
        // SEAM-16 INV-EXT-61: broker-observed values only; `usage` cannot carry a worker's figure
        for (meter, amount) in [
            (PLUGIN_INVOCATIONS, 1),
            (PLUGIN_CPU_MS, usage.cpu_ms),
            (PLUGIN_OUTPUT_BYTES, usage.output_bytes),
            (PLUGIN_EGRESS_BYTES, usage.egress_bytes),
        ] {
            if amount > 0 {
                self.add(&series.key(meter), amount);
            }
        }
    }

    fn add(&self, key: &SeriesKey, amount: u64) {
        let Err(full) = self.set.add(key, amount) else {
            return;
        };
        // SEAM-25 INV-BIL-19: owner ruling B3, while disabled, a full reserve forces one seal per period and never
        // refuses the invocation
        if !self.forced.swap(true, Ordering::AcqRel) {
            self.cut(false, false);
        }
        if self.set.add(key, amount).is_err() {
            // rate-limited: the 1st, 2nd, 4th, 8th ... refused add is logged, with the running total
            let refused = self
                .refused
                .fetch_add(1, Ordering::Relaxed)
                .saturating_add(1);
            if refused.is_power_of_two() {
                tracing::warn!(
                    scope = "node",
                    err.code = full.code(),
                    reserve = ?full,
                    refused_total = refused,
                    "broker metering: the counter reserve is full after a forced seal; the invocation was not counted (metering disabled)"
                );
            }
        }
    }

    /// Seals a checkpoint per active namespace (every namespace seen, with `fin`), logs each (B6) and releases each
    /// unappended (B1). `periodic`: the period task's cut, which re-arms the forced seal. Returns the sealed
    /// checkpoints, already released.
    pub fn cut(&self, fin: bool, periodic: bool) -> Vec<SealedCheckpoint> {
        let mut c = lock(&self.cut);
        if c.drained {
            return Vec::new();
        }
        let mono = self.monotonic_ms();
        let now = self.now_ms();
        let end = if fin { now } else { align(now) }.max(c.interval_start_ms);
        let boundary = CheckpointBoundary {
            interval_start_ms: c.interval_start_ms,
            interval_end_ms: end,
            monotonic_elapsed_ms: mono.saturating_sub(c.last_monotonic_ms),
            monotonic_now_ms: mono,
            time_quality: TIME_UNQUALIFIED,
            topology_generation: TOPOLOGY_GENERATION,
            r#final: fin,
        };
        let sealed = match self.set.seal(boundary) {
            Ok(s) => s,
            Err(e) => {
                tracing::error!(
                    scope = "node",
                    err.code = e.code(),
                    "broker metering: a checkpoint failed its evidence check; nothing sealed, the counts carry over"
                );
                return Vec::new();
            }
        };
        let producer = self.set.producer();
        for s in &sealed {
            // SEAM-18 INV-TEL-10: namespace scope; counts and sizes only, no bucket, principal, binding or series value
            tracing::info!(
                scope = "namespace",
                ns = %s.namespace,
                producer_kind = "ExtensionHost",
                producer_index = producer.index,
                boot_seq = producer.epoch.boot_seq,
                reset_seen = self.reset_seen,
                seq = s.seq,
                parts = s.parts.len(),
                series = s.series,
                bytes = s.byte_len(),
                is_final = s.r#final,
                time_quality = TIME_UNQUALIFIED,
                disposition = "inspected-not-appended",
                "broker metering: checkpoint sealed"
            );
            // SEAM-25 INV-BIL-31: never acknowledged without an append; metering is disabled, so it is released
            // unappended (owner ruling B1, SEAM-25 §9 DEV-2)
            self.set.discard_unappended(s.namespace, s.seq);
        }
        c.interval_start_ms = end;
        c.last_monotonic_ms = mono;
        if fin {
            c.drained = true;
            self.sealed_final.store(true, Ordering::Release);
        }
        if periodic {
            self.forced.store(false, Ordering::Release);
        }
        sealed
    }

    /// The graceful end: stops the period task and seals `final` for every namespace seen (SEAM-25 §3.9 rule 3),
    /// returning those checkpoints (empty after the first drain). Once only.
    pub fn drain(&self) -> Vec<SealedCheckpoint> {
        {
            let (m, cv) = &*self.stop;
            *lock(m) = true;
            cv.notify_all();
        }
        self.cut(true, false)
    }

    /// Starts the period task: a cut at every `period` boundary of the producer's time until [`PluginMeters::drain`]
    /// (the lb's cadence: [`CHECKPOINT_PERIOD_MS`]).
    ///
    /// # Errors
    /// The thread cannot be spawned.
    pub fn spawn_period(self: &Arc<Self>, period: Duration) -> io::Result<()> {
        let weak: Weak<Self> = Arc::downgrade(self);
        let stop = Arc::clone(&self.stop);
        let period_ms = i64::try_from(period.as_millis())
            .unwrap_or(CHECKPOINT_PERIOD_MS)
            .max(1);
        std::thread::Builder::new()
            .name("ext-metering".into())
            .spawn(move || {
                loop {
                    // until the next boundary of the producer's time
                    let wait = match weak.upgrade() {
                        Some(m) => {
                            let left = period_ms.saturating_sub(m.now_ms().rem_euclid(period_ms));
                            Duration::from_millis(u64::try_from(left).unwrap_or(1).max(1))
                        }
                        None => return,
                    };
                    let (lk, cv) = &*stop;
                    let g = lock(lk);
                    let (g, _) = cv
                        .wait_timeout_while(g, wait, |stopped| !*stopped)
                        .unwrap_or_else(PoisonError::into_inner);
                    if *g {
                        return;
                    }
                    drop(g);
                    match weak.upgrade() {
                        Some(m) => {
                            m.cut(false, true);
                        }
                        None => return,
                    }
                }
            })
            .map(drop)
    }
}

impl Drop for PluginMeters {
    fn drop(&mut self) {
        // the host's end is a drain too, if `drain` did not run (a no-op after it)
        self.drain();
    }
}

/// `t` aligned down to the checkpoint period.
fn align(t: i64) -> i64 {
    t.saturating_sub(t.rem_euclid(CHECKPOINT_PERIOD_MS))
}

#[cfg(test)]
mod tests;
