// A product build starts the producer only from storage's `OwnMeterProducer` answer (S4.21 5b-2b, [`own`]), and only
// with CP-021; the bed's inputs (the `metering` table, its state directory, the pinned test clock) are unreachable there.
#![cfg_attr(not(feature = "bed-file-identity"), allow(dead_code, unused_imports))]
//! WP-D3-20 (S4.20) task 1: the lb's `LbRelay` producer checkpoints, sealed and inspected (SEAM-25 §3.9, §9 DEV-2
//! "sealed checkpoints inspected, not appended"; SEAM-18 §3.18). S4.20 slice 1: with `metering.append` on, an appender
//! ([`append`]) replaces B1 and appends them through C2 `AppendMeterCheckpoint`; off (the default), B1 holds exactly as
//! below. S4.21 5b-2b (XO ruling (d), 17 November 2026): a product build (CP-021) installs the producer storage answers
//! to C2 `OwnMeterProducer` ([`own`]); before the answer nothing is counted (B2 below). It honours `metering.append`
//! exactly as the bed's producer does (the S4.20 gate, XO, 17 November 2026: default off until the A/B).
//!
//! Owner rulings (SEAM-25 and SEAM-18 owner nv-stx3; recorded in the PR body, seam text owed to the docs PR):
//! - B1: metering stays disabled and the lb has no `metering_enabled` input. The producer counts and seals but never
//!   appends: each sealed checkpoint is logged, then released by `discard_unappended`, never `acknowledge`, so
//!   INV-BIL-31 holds and the state stays `Normal`. The disabled range is a `metering-disabled` gap (§3.22.4).
//! - B2: no producer without an installed `ProducerId`. In a bed build only the `metering` table supplies one (minted by
//!   the bed seed tool from OS entropy, never derived); in a product build only storage's `OwnMeterProducer` answer
//!   (S4.21 5b-2b, storage mints it with the kernel's `ProducerKind`). Without it [`LbMetering`] is never built and
//!   nothing is counted.
//! - B3: while disabled, `ReserveFull` forces one seal per period; an add that still fails is logged (rate-limited)
//!   and never refuses the request (`BIL_METER_RESERVE_FULL` applies only when enabled).
//! - B4: `seq` is per (producer, epoch, namespace), from 1; an idle namespace gets no checkpoint (the counter set's).
//! - B5: cuts every [`CHECKPOINT_PERIOD_MS`] of the bed's qualified time ([`BedClock`]); without it, monotonic time with
//!   `time_quality = unqualified`. `topology_generation` is the bed's installed view, generation 1 (the HELLO's, SEAM-11
//!   OD-TOP-04).
//! - B6 (SEAM-18): one INFO line per sealed checkpoint at namespace scope: kind, index, boot_seq, reset_seen, seq, parts,
//!   series count and byte length. No bucket, principal or series value.
//!
//! The epoch: before its first count the producer reads `<state>/boot-seq`, takes the next value
//! ([`next_boot_seq`]: missing, garbage or a wrap restart at 1 with `reset_seen`), writes it to a temporary file,
//! `fdatasync`s it, renames it over `boot-seq` and `fsync`s the directory (SEAM-18 §3.18). The product path is SEAM-19
//! §3.9's `/var/lib/nv-stx/producers/nvstx-lb/`; the bed, which has no such directory, keeps it under the lb's runtime
//! directory, `<runtime_dir>/producers/nvstx-lb/` (no configuration key).

use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::time::{Duration, Instant};

use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};
use nv_stx_billing::ledger::PrincipalRef;
use nv_stx_billing::producer::{
    CHECKPOINT_PERIOD_MS, CheckpointBoundary, CounterLimits, MeterCounterSet, Producer,
    ProducerEpoch, ProducerKind, SealedCheckpoint, SeriesKey,
};
use nv_stx_billing::request_class::class_of;
#[cfg(feature = "bed-file-identity")]
use nv_stx_identity::names::is_dev_trust_domain;
use nv_stx_locks::time::TimeQuality;
use nv_stx_s3::op::S3OperationId;
use nv_stx_telemetry::producer::next_boot_seq;
use nv_stx_types::id::{BucketId, NamespaceId, PrincipalId, ProducerId};

use super::Stage;
use super::clock::HeadClock;
#[cfg(feature = "bed-file-identity")]
use crate::config::{LbConfigError, MeteringConfig, field};

/// The config key.
#[cfg(feature = "bed-file-identity")]
const KEY: &str = "metering";
/// SEAM-19 §3.9: the lb's producer account directory under `producers/`.
pub(crate) const ACCOUNT: &str = "nvstx-lb";
/// SEAM-18 §3.18: the counter file.
pub(crate) const BOOT_SEQ_FILE: &str = "boot-seq";
/// The temporary file it is written through (a leftover one is never read).
const BOOT_SEQ_TMP: &str = "boot-seq.tmp";
/// SEAM-11 OD-TOP-04: no cluster topology counter yet; the bed's installed view is generation 1, as its HELLO says.
pub(crate) const BED_TOPOLOGY_GENERATION: u64 = 1;
/// The longest `boot-seq` file read (a `u32` and a newline fit many times over).
const BOOT_SEQ_MAX: u64 = 64;

/// `metering`, admitted for `trust_domain`.
///
/// # Errors
/// A field refusal outside a dev trust domain.
#[cfg(feature = "bed-file-identity")]
pub(crate) fn admit(
    m: MeteringConfig,
    trust_domain: &str,
) -> Result<MeteringConfig, LbConfigError> {
    // SEAM-25 INV-BIL-30: the bed's stand-in assignment exists only on a dev trust domain, like the endpoint directory
    if !is_dev_trust_domain(trust_domain) {
        return Err(field(KEY, "refused outside a dev trust domain (bed only)"));
    }
    Ok(m)
}

/// The bed's producer state directory: `<runtime_dir>/producers/nvstx-lb`.
#[cfg(feature = "bed-file-identity")]
pub(crate) fn bed_state_dir(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join("producers").join(ACCOUNT)
}

/// The next `boot_seq` and `reset_seen` for a producer whose counter lives in `dir`, written durably before it is
/// returned (module documentation).
///
/// # Errors
/// The directory cannot be created or is a symlink, or the new value cannot be written durably.
pub(crate) fn next_boot(dir: &Path) -> io::Result<(u32, bool)> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    if !std::fs::symlink_metadata(dir)?.is_dir() {
        return Err(io::Error::other(
            "the producer directory is a symlink or not a directory",
        ));
    }
    let nofollow = rustix::fs::OFlags::NOFOLLOW.bits().cast_signed();
    let path = dir.join(BOOT_SEQ_FILE);
    // missing or unreadable is a reset (SEAM-18 §3.18), never a refusal
    let prev = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nofollow)
        .open(&path)
        .ok()
        .and_then(|f| {
            let mut s = String::new();
            f.take(BOOT_SEQ_MAX).read_to_string(&mut s).ok().map(|_| s)
        });
    let (boot_seq, reset_seen) = next_boot_seq(prev.as_deref());
    let tmp = dir.join(BOOT_SEQ_TMP);
    // a leftover temporary file (a crash between write and rename) is removed, never reused: its mode and owner are
    // not ours to trust, and the new one is created fresh at 0600
    match std::fs::remove_file(&tmp) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(nofollow)
            .open(&tmp)?;
        f.write_all(format!("{boot_seq}\n").as_bytes())?;
        f.sync_data()?;
    }
    std::fs::rename(&tmp, &path)?;
    std::fs::File::open(dir)?.sync_all()?;
    Ok((boot_seq, reset_seen))
}

/// What a request already holds for its count (no new lookup): the namespace and principal from the verified
/// evidence, and the bucket when authorization resolved it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct MeterFacts {
    /// The endpoint's namespace, from CP-021's verified evidence.
    pub(crate) namespace: Option<NamespaceId>,
    /// The verified credential's principal.
    pub(crate) principal: Option<PrincipalId>,
    /// The bucket the decision read, when the request named one.
    pub(crate) bucket: Option<BucketId>,
}

/// SEAM-25 §3.7: a request counts once at its terminal response with 2xx or 3xx, or a 4xx after authentication other
/// than 403 and 429. 5xx (`SlowDown` included), 403, 429 and every refusal before authentication do not count.
pub(crate) fn counts(stage: Stage, status: u16) -> bool {
    // SEAM-25 INV-BIL-24: authentication failures are never counted; the stage says whether SigV4 verified
    stage.authenticated()
        && match status {
            200..=399 => true,
            400..=499 => status != 403 && status != 429,
            _ => false,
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

/// The lb's `LbRelay` producer (module documentation).
#[derive(Debug)]
pub(crate) struct LbMetering {
    set: MeterCounterSet,
    reset_seen: bool,
    clock: Option<HeadClock>,
    origin: Instant,
    cut: Mutex<Cut>,
    /// A forced seal already ran in this period (B3).
    forced: AtomicBool,
    /// Adds refused after a forced seal (B3), for the rate-limited warning.
    refused: AtomicU64,
    /// The `final` checkpoints are sealed (the drain ran): no later add can reach a checkpoint of this epoch.
    sealed_final: AtomicBool,
    /// Adds refused because they came after the `final` seal, for their warning.
    after_final: AtomicU64,
    stop: Stop,
    /// S4.20: the appender, when `metering.append` is on ([`LbMetering::attach`]); without it, B1.
    appender: OnceLock<append::Appender>,
    /// Tests only: a pinned clock (now in ms, its `TimeQuality` code, monotonic ms), so a checkpoint's bytes are fixed.
    #[cfg(test)]
    pinned: Option<Pinned>,
}

/// Tests only: the pinned clock of [`LbMetering::open_pinned`]: (now in ms, its SEAM-06 `TimeQuality` code, monotonic
/// ms since the producer opened).
pub(crate) type Pinned = Arc<Mutex<(i64, u32, u64)>>;

impl LbMetering {
    /// The producer for `m`, its epoch taken from the counter in `state_dir`; `clock` is the bed's qualified time.
    ///
    /// # Errors
    /// The counter cannot be read and written durably, the nonce cannot be drawn, or the producer is refused.
    #[cfg(feature = "bed-file-identity")]
    pub(crate) fn open(
        m: MeteringConfig,
        state_dir: &Path,
        clock: Option<HeadClock>,
    ) -> io::Result<Self> {
        Self::open_assigned(m.producer_id, m.producer_index, state_dir, clock)
    }

    /// (S4.21 5b-2b) The producer `producer_id` at `producer_index`, as installed: the bed's `metering` table
    /// ([`LbMetering::open`]) or, in a product build, storage's `OwnMeterProducer` answer ([`own`]). Its epoch is taken
    /// from the counter in `state_dir`; `clock` is the head-time producer.
    ///
    /// # Errors
    /// As [`LbMetering::open`].
    pub(crate) fn open_assigned(
        producer_id: ProducerId,
        producer_index: u16,
        state_dir: &Path,
        clock: Option<HeadClock>,
    ) -> io::Result<Self> {
        let (boot_seq, reset_seen) = next_boot(state_dir)?;
        let mut nonce = [0u8; 4];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| io::Error::other("entropy"))?;
        let epoch = ProducerEpoch {
            boot_seq,
            boot_nonce: u32::from_be_bytes(nonce),
        };
        Self::build(producer_id, producer_index, epoch, reset_seen, clock, None)
    }

    /// Tests only: the producer for `m` at a fixed `epoch`, on the pinned clock `pinned` (no boot-seq file, no
    /// entropy), so its checkpoints are byte-for-byte reproducible.
    #[cfg(all(test, feature = "bed-file-identity"))]
    pub(crate) fn open_pinned(
        m: MeteringConfig,
        epoch: ProducerEpoch,
        pinned: Pinned,
    ) -> io::Result<Self> {
        Self::build(
            m.producer_id,
            m.producer_index,
            epoch,
            false,
            None,
            Some(pinned),
        )
    }

    fn build(
        producer_id: ProducerId,
        producer_index: u16,
        epoch: ProducerEpoch,
        reset_seen: bool,
        clock: Option<HeadClock>,
        #[cfg_attr(not(test), allow(unused_variables))] pinned: Option<Pinned>,
    ) -> io::Result<Self> {
        let boot_seq = epoch.boot_seq;
        let producer = Producer {
            id: producer_id,
            kind: ProducerKind::LbRelay,
            index: producer_index,
            epoch,
        };
        let set = MeterCounterSet::new(producer, CounterLimits::DEFAULT)
            .map_err(|e| io::Error::other(e.code()))?;
        let origin = Instant::now();
        let me = Self {
            set,
            reset_seen,
            clock,
            origin,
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
            appender: OnceLock::new(),
            #[cfg(test)]
            pinned,
        };
        let (now, _) = me.now();
        lock(&me.cut).interval_start_ms = me.align(now);
        tracing::info!(
            scope = "node",
            producer_kind = "LbRelay",
            producer_index,
            boot_seq,
            reset_seen,
            time_quality = me.now().1,
            "lb metering: producer started (checkpoints are sealed and inspected; appended only once an appender is \
             attached)"
        );
        Ok(me)
    }

    /// The counter table (tests and the drain).
    #[cfg(test)]
    pub(crate) fn set(&self) -> &MeterCounterSet {
        &self.set
    }

    /// (S4.21 5b-2b) The SEAM-18 `ProducerId` this producer stamps on its checkpoints.
    #[cfg_attr(
        feature = "bed-file-identity",
        allow(
            dead_code,
            reason = "a bed build installs its configured producer; only its tests ask"
        )
    )]
    pub(crate) fn producer_id(&self) -> ProducerId {
        self.set.producer().id
    }

    fn monotonic_ms(&self) -> u64 {
        #[cfg(test)]
        if let Some(p) = &self.pinned {
            return lock(p).2;
        }
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Now, and its SEAM-06 `TimeQuality` code: the bed's qualified time, else monotonic milliseconds (B5).
    fn now(&self) -> (i64, u32) {
        #[cfg(test)]
        if let Some(p) = &self.pinned {
            let g = lock(p);
            return (g.0, g.1);
        }
        match self.clock.as_ref().and_then(HeadClock::now) {
            Some(q) => (
                q.lower().as_millis(),
                u32::from(TimeQuality::Qualified.code()),
            ),
            None => (
                i64::try_from(self.monotonic_ms()).unwrap_or(i64::MAX),
                u32::from(TimeQuality::Unqualified.code()),
            ),
        }
    }

    /// `t` aligned down to the period.
    fn align(&self, t: i64) -> i64 {
        t.saturating_sub(t.rem_euclid(CHECKPOINT_PERIOD_MS))
    }

    /// Counts one terminal response (SEAM-25 §3.7), with no new lookup and no refusal.
    pub(crate) fn count(
        &self,
        facts: &MeterFacts,
        op: Option<S3OperationId>,
        stage: Stage,
        status: u16,
    ) {
        if !counts(stage, status) {
            return;
        }
        let (Some(namespace), Some(principal), Some(op)) = (facts.namespace, facts.principal, op)
        else {
            return;
        };
        // SEAM-25 INV-BIL-24: one class per operation (CT-BIL-05), never a default class
        let Some(meter) = class_of(op.code()) else {
            tracing::error!(op = ?op, "lb metering: an operation without a request class was not counted");
            return;
        };
        let key = SeriesKey {
            namespace,
            bucket: facts.bucket,
            principal: PrincipalRef::Principal(principal),
            binding: None,
            meter,
        };
        if self.sealed_final.load(Ordering::Acquire) {
            // SEAM-25 INV-BIL-04: an add after the `final` seal would reach no checkpoint; it is refused and logged,
            // never lost silently (node scope: the running total only, no bucket, principal or series value)
            let dropped = self
                .after_final
                .fetch_add(1, Ordering::Relaxed)
                .saturating_add(1);
            tracing::warn!(
                scope = "node",
                producer_kind = "LbRelay",
                dropped = 1u64,
                dropped_total = dropped,
                "lb metering: a request was counted after the final checkpoint was sealed; it was served and not counted"
            );
            return;
        }
        if let Err(full) = self.set.add(&key, 1) {
            // SEAM-25 INV-BIL-19: owner ruling B3, while disabled, a full reserve forces one seal per period and never refuses
            if !self.forced.swap(true, Ordering::AcqRel) {
                self.cut(false, false);
            }
            if self.set.add(&key, 1).is_err() {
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
                        "lb metering: the counter reserve is full after a forced seal; the request was served and not counted (metering disabled)"
                    );
                }
            }
        }
    }

    /// Seals a checkpoint per active namespace (every namespace seen, with `fin`) and logs each (B6). Without an
    /// appender it releases each unappended (B1); with one (S4.20) it keeps them and, after releasing the cut lock,
    /// kicks a flush. `periodic`: the period task's cut, which re-arms the forced seal.
    pub(crate) fn cut(&self, fin: bool, periodic: bool) -> Vec<SealedCheckpoint> {
        let sealed = self.cut_locked(fin, periodic);
        // S4.20: the flush runs on the runtime, never under the cut lock; every cut kicks one, so a kept checkpoint is
        // retried each period even when its namespace has gone idle
        if let Some(a) = self.appender.get() {
            a.kick();
        }
        sealed
    }

    fn cut_locked(&self, fin: bool, periodic: bool) -> Vec<SealedCheckpoint> {
        let mut c = lock(&self.cut);
        if c.drained {
            return Vec::new();
        }
        let mono = self.monotonic_ms();
        let (now, time_quality) = self.now();
        let end = if fin { now } else { self.align(now) }.max(c.interval_start_ms);
        let boundary = CheckpointBoundary {
            interval_start_ms: c.interval_start_ms,
            interval_end_ms: end,
            monotonic_elapsed_ms: mono.saturating_sub(c.last_monotonic_ms),
            monotonic_now_ms: mono,
            time_quality,
            topology_generation: BED_TOPOLOGY_GENERATION,
            r#final: fin,
        };
        let sealed = match self.set.seal(boundary) {
            Ok(s) => s,
            Err(e) => {
                tracing::error!(
                    scope = "node",
                    err.code = e.code(),
                    "lb metering: a checkpoint failed its evidence check; nothing sealed, the counts carry over"
                );
                return Vec::new();
            }
        };
        let epoch = self.set.producer().epoch;
        let appender = self.appender.get();
        let disposition = if appender.is_some() {
            "pending-append"
        } else {
            "inspected-not-appended"
        };
        if let Some(a) = appender {
            a.note(&sealed);
        }
        for s in &sealed {
            // SEAM-18 INV-TEL-10: namespace scope; counts and sizes only, no bucket, principal or series value
            tracing::info!(
                scope = "namespace",
                ns = %s.namespace,
                producer_kind = "LbRelay",
                producer_index = self.set.producer().index,
                boot_seq = epoch.boot_seq,
                reset_seen = self.reset_seen,
                seq = s.seq,
                parts = s.parts.len(),
                series = s.series,
                bytes = s.byte_len(),
                is_final = s.r#final,
                time_quality,
                disposition,
                "lb metering: checkpoint sealed"
            );
            // SEAM-25 INV-BIL-31: never acknowledged without an append; released unappended while disabled (B1). With
            // the appender it stays pending until its append commits (S4.20)
            if appender.is_none() {
                self.set.discard_unappended(s.namespace, s.seq);
            }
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

    /// The graceful end: stops the period task and seals `final` for every namespace seen (§3.9 rule 3), returning
    /// those checkpoints (empty after the first drain). Once only. The caller has ended every counting task first
    /// ([`crate::serve::close`]).
    pub(crate) fn drain(&self) -> Vec<SealedCheckpoint> {
        {
            let (m, cv) = &*self.stop;
            *lock(m) = true;
            cv.notify_all();
        }
        self.cut(true, false)
    }

    /// Starts the period task: a cut at every period boundary of the producer's time until [`LbMetering::drain`].
    ///
    /// # Errors
    /// The thread cannot be spawned.
    pub(crate) fn spawn_period(self: &Arc<Self>, period: Duration) -> io::Result<()> {
        let weak: Weak<Self> = Arc::downgrade(self);
        let stop = Arc::clone(&self.stop);
        let period_ms = i64::try_from(period.as_millis())
            .unwrap_or(CHECKPOINT_PERIOD_MS)
            .max(1);
        std::thread::Builder::new()
            .name("lb-metering".into())
            .spawn(move || {
                loop {
                    // until the next boundary of the producer's time
                    let wait = match weak.upgrade() {
                        Some(m) => {
                            let (now, _) = m.now();
                            let left = period_ms.saturating_sub(now.rem_euclid(period_ms));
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

impl Drop for LbMetering {
    fn drop(&mut self) {
        // the pipeline's end is a drain too, if `drain` did not run (a no-op after it)
        self.drain();
    }
}

pub(crate) mod append;
pub(crate) mod own;
pub(crate) use own::MeterSlot;

// the tests build the bed's `MeteringConfig`, which a product build does not have
#[cfg(feature = "bed-file-identity")]
#[cfg(test)]
mod tests;
