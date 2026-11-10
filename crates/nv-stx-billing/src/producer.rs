//! Counter checkpoints sealed by producers (SEAM-25 §3.9, §3.22.1-§3.22.2).
//!
//! - Identity: SEAM-18's [`ProducerId`] (from the producer's installed assignment, never derived), [`ProducerKind`] and
//!   [`ProducerEpoch`], re-exported here; [`pack_epoch`] is the billing wire form of an epoch.
//! - [`MeterCounterSet`]: the bounded per-process counter table. The table is preallocated: a slot array probed by
//!   open addressing points into a cell arena of [`CounterLimits::per_process`] cells. [`MeterCounterSet::add`] finds
//!   an existing series with atomic loads only and counts it with an atomic add (no allocation, lock, I/O or message);
//!   only a new series takes the insert lock. Cells are never reused within an epoch, because a series' `cumulative`
//!   runs from the epoch's start. One atomic cell per series (the per-core split of §3.9's sketch is not built).
//! - [`MeterCounterSet::seal`]: one sealed checkpoint per namespace with activity since its previous seal (and, with
//!   `final`, per namespace seen in the epoch). `seq` is per (producer, epoch, namespace): it starts at 1 and adds 1 per
//!   sealed checkpoint; a namespace with no activity in a period gets no checkpoint and consumes no seq (owner ruling
//!   B4). A checkpoint's parts hold at most [`MAX_SERIES_PER_PART`] series each and share its seq; every part is built
//!   through [`evidence::encode`], which checks it and its 16 KiB bound. Σ delta of a series over its checkpoints equals
//!   its last `cumulative`.
//! - A sealed checkpoint is immutable until it is released ([`MeterCounterSet::unappended`] returns the same bytes for a
//!   resend). [`MeterCounterSet::acknowledge`] releases it after its append committed; while metering is disabled
//!   [`MeterCounterSet::discard_unappended`] releases it with no append (owner ruling B1: inspected, not appended).
//!
//! Pure and integer-only: no clock (the caller supplies every time), no I/O, no float.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};

pub use nv_stx_telemetry::producer::{ProducerEpoch, ProducerKind};
pub use nv_stx_types::id::ProducerId;
use nv_stx_types::id::{BindingId, BucketId, NamespaceId};

use crate::evidence::{
    self, Body, CounterCheckpoint, EVIDENCE_PRODUCER_KINDS, EvidenceError, MAX_SERIES_PER_PART,
    MeteringEvidence, SCHEMA_VERSION, SeriesDelta,
};
use crate::ledger::{PRINCIPAL_KIND_ANONYMOUS, PRINCIPAL_KIND_PRINCIPAL, PrincipalRef};
use crate::meter::MeterOrdinal;

/// Checkpoint period of trusted time (§3.9 rule 1, §3.28).
pub const CHECKPOINT_PERIOD_MS: i64 = 60_000;
/// Sealed, unreleased checkpoints a namespace may hold (§3.9 rule 2).
pub const MAX_UNACKED_CHECKPOINTS: usize = 16;
/// The oldest unreleased checkpoint's age at which the producer stops billable admission (§3.22.1).
pub const MAX_UNACKED_AGE_MS: u64 = 15 * 60_000;
/// More unreleased checkpoints than this is `Lagging` (§3.22.2).
pub const LAGGING_AFTER: usize = 2;

/// Billing wire form of a SEAM-18 `ProducerEpoch`: `(boot_seq << 32) | boot_nonce`, so epochs order by `boot_seq`.
#[must_use]
pub fn pack_epoch(e: ProducerEpoch) -> u64 {
    (u64::from(e.boot_seq) << 32) | u64::from(e.boot_nonce)
}

/// One counter series (§3.9).
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct SeriesKey {
    /// The namespace: always present, and the checkpoint the series goes into.
    pub namespace: NamespaceId,
    /// The bucket, when the request named one the lb resolved.
    pub bucket: Option<BucketId>,
    /// The actor or binding principal (§3.7).
    pub principal: PrincipalRef,
    /// Plugin meters: binding and binding generation.
    pub binding: Option<(BindingId, u64)>,
    /// The counter meter.
    pub meter: MeterOrdinal,
}

/// The table's bounds (§3.22.1).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CounterLimits {
    /// Series per process.
    pub per_process: u32,
    /// Series per namespace.
    pub per_namespace: u32,
}

impl CounterLimits {
    /// §3.22.1: 65,536 series per process, 8,192 per namespace.
    pub const DEFAULT: CounterLimits = CounterLimits {
        per_process: 65_536,
        per_namespace: 8_192,
    };
}

/// The producer a counter set seals for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Producer {
    /// SEAM-18 `ProducerId` from the installed assignment.
    pub id: ProducerId,
    /// `LbRelay`, `StorageWorker` or `ExtensionHost`.
    pub kind: ProducerKind,
    /// The SEAM-18 index on its node.
    pub index: u16,
    /// This process start's epoch.
    pub epoch: ProducerEpoch,
}

/// A new series did not fit (§3.22.1 row 2).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ReserveFull {
    /// The namespace holds [`CounterLimits::per_namespace`] series.
    Namespace,
    /// The process holds [`CounterLimits::per_process`] series.
    Process,
}

impl ReserveFull {
    /// The SEAM-25 code a refusal would carry while metering is enabled.
    #[must_use]
    pub const fn code(self) -> &'static str {
        "BIL_METER_RESERVE_FULL"
    }
}

/// Where a cut falls (§3.9 rule 1; every value is the caller's).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CheckpointBoundary {
    /// Interval start (aligned to [`CHECKPOINT_PERIOD_MS`] when time is qualified).
    pub interval_start_ms: i64,
    /// Interval end.
    pub interval_end_ms: i64,
    /// Monotonic time the interval covered.
    pub monotonic_elapsed_ms: u64,
    /// The caller's monotonic clock now (ages of unreleased checkpoints).
    pub monotonic_now_ms: u64,
    /// SEAM-06 `TimeQuality` code.
    pub time_quality: u32,
    /// The producer's installed topology generation.
    pub topology_generation: u64,
    /// Graceful end of this epoch (drain).
    pub r#final: bool,
}

/// One namespace's sealed checkpoint: its parts' encoded `MeteringEvidence` bytes, immutable.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SealedCheckpoint {
    /// The namespace.
    pub namespace: NamespaceId,
    /// Its seq.
    pub seq: u64,
    /// It carries `final`.
    pub r#final: bool,
    /// How many series its parts carry.
    pub series: usize,
    /// One encoded `MeteringEvidence` per part, in part order.
    pub parts: Vec<Vec<u8>>,
}

impl SealedCheckpoint {
    /// Total encoded bytes of its parts.
    #[must_use]
    pub fn byte_len(&self) -> usize {
        self.parts
            .iter()
            .map(Vec::len)
            .fold(0, usize::saturating_add)
    }
}

/// §3.22.2 producer metering state of one namespace.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ProducerMeteringState {
    /// At most [`LAGGING_AFTER`] unreleased checkpoints.
    Normal,
    /// More than [`LAGGING_AFTER`].
    Lagging,
    /// [`MAX_UNACKED_CHECKPOINTS`] unreleased, or the oldest at least [`MAX_UNACKED_AGE_MS`] old.
    StopBillable,
}

/// One arena cell: a series' key, published once, and its cumulative count since the epoch's start.
#[derive(Debug, Default)]
struct Cell {
    key: OnceLock<SeriesKey>,
    cumulative: AtomicU64,
}

/// What only a new series changes.
#[derive(Debug, Default)]
struct InsertState {
    used: u32,
    per_namespace: BTreeMap<NamespaceId, u32>,
}

#[derive(Clone, Debug)]
struct Pending {
    sealed_at_ms: u64,
    checkpoint: SealedCheckpoint,
}

/// What only a seal or a release changes.
#[derive(Debug, Default)]
struct SealState {
    /// Per cell, its cumulative at its last seal.
    sealed_base: Vec<u64>,
    next_seq: BTreeMap<NamespaceId, u64>,
    seen: BTreeSet<NamespaceId>,
    pending: BTreeMap<NamespaceId, VecDeque<Pending>>,
    last_monotonic_ms: u64,
}

/// The bounded counter table of one producer (module documentation).
#[derive(Debug)]
pub struct MeterCounterSet {
    producer: Producer,
    limits: CounterLimits,
    /// 0 = empty, else the cell index + 1.
    slots: Box<[AtomicU32]>,
    mask: usize,
    cells: Box<[Cell]>,
    insert: Mutex<InsertState>,
    seal: Mutex<SealState>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn slot_hash(key: &SeriesKey) -> usize {
    let mut h = DefaultHasher::new();
    key.hash(&mut h);
    // the low bits index the slot array (its length is a power of two); a 32-bit target keeps the low half
    usize::try_from(h.finish() & u64::from(u32::MAX)).unwrap_or(0)
}

impl MeterCounterSet {
    /// An empty table for `producer` within `limits`, every slot and cell allocated now.
    ///
    /// # Errors
    /// [`EvidenceError::Rejected`] for a producer kind that may not produce billing evidence or an all-zero epoch.
    pub fn new(producer: Producer, limits: CounterLimits) -> Result<Self, EvidenceError> {
        // SEAM-25 INV-BIL-30: only LbRelay, StorageWorker and ExtensionHost produce billing evidence
        if !EVIDENCE_PRODUCER_KINDS.contains(&u32::from(producer.kind.code())) {
            return Err(EvidenceError::Rejected("producer_kind"));
        }
        if pack_epoch(producer.epoch) == 0 {
            return Err(EvidenceError::Rejected("boot_epoch is 0"));
        }
        let cells_n = usize::try_from(limits.per_process).unwrap_or(usize::MAX);
        let slots_n = cells_n
            .checked_mul(2)
            .and_then(usize::checked_next_power_of_two)
            .ok_or(EvidenceError::Rejected("counter limits"))?;
        let slots: Box<[AtomicU32]> = (0..slots_n).map(|_| AtomicU32::new(0)).collect();
        let cells: Box<[Cell]> = (0..cells_n).map(|_| Cell::default()).collect();
        Ok(Self {
            producer,
            limits,
            mask: slots_n.saturating_sub(1),
            slots,
            cells,
            insert: Mutex::new(InsertState::default()),
            seal: Mutex::new(SealState {
                sealed_base: vec![0; cells_n],
                ..SealState::default()
            }),
        })
    }

    /// The producer this table seals for.
    #[must_use]
    pub fn producer(&self) -> Producer {
        self.producer
    }

    /// Series in the table.
    #[must_use]
    pub fn series(&self) -> u32 {
        lock(&self.insert).used
    }

    /// The cell holding `key`, probing from its hash; `Err(at)`: absent, and `at` is the first empty slot.
    fn find(&self, key: &SeriesKey) -> Result<&Cell, usize> {
        let start = slot_hash(key);
        for i in 0..self.slots.len() {
            let at = start.wrapping_add(i) & self.mask;
            let Some(slot) = self.slots.get(at) else {
                break;
            };
            let v = slot.load(Ordering::Acquire);
            if v == 0 {
                return Err(at);
            }
            let cell = v
                .checked_sub(1)
                .and_then(|c| usize::try_from(c).ok())
                .and_then(|c| self.cells.get(c));
            if let Some(cell) = cell
                && cell.key.get() == Some(key)
            {
                return Ok(cell);
            }
        }
        // the slot array is at least twice the arena, so a probe always meets an empty slot first
        Err(usize::MAX)
    }

    fn count(cell: &Cell, amount: u64) {
        // a saturating add, so a counter never wraps into a false small value
        let _ = cell
            .cumulative
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |c| {
                Some(c.saturating_add(amount))
            });
    }

    /// Adds `amount` to `key`'s series: the only hot-path call.
    ///
    /// # Errors
    /// [`ReserveFull`] when `key` is a new series and its namespace or the process is at its bound; the table is
    /// unchanged and every existing series keeps counting.
    pub fn add(&self, key: &SeriesKey, amount: u64) -> Result<(), ReserveFull> {
        // SEAM-25 INV-BIL-05: an existing series counts with atomic loads and one atomic add: no lock, no allocation
        if let Ok(cell) = self.find(key) {
            Self::count(cell, amount);
            return Ok(());
        }
        let mut st = lock(&self.insert);
        // another thread may have inserted it meanwhile
        let at = match self.find(key) {
            Ok(cell) => {
                Self::count(cell, amount);
                return Ok(());
            }
            Err(at) => at,
        };
        if st.used >= self.limits.per_process {
            return Err(ReserveFull::Process);
        }
        let in_ns = st.per_namespace.get(&key.namespace).copied().unwrap_or(0);
        // SEAM-25 INV-BIL-17: the namespace bound is per namespace, so one namespace's series never use another's
        if in_ns >= self.limits.per_namespace {
            return Err(ReserveFull::Namespace);
        }
        let index = st.used;
        let (Some(cell), Some(slot)) = (
            usize::try_from(index).ok().and_then(|i| self.cells.get(i)),
            self.slots.get(at),
        ) else {
            return Err(ReserveFull::Process);
        };
        if cell.key.set(key.clone()).is_err() {
            return Err(ReserveFull::Process);
        }
        Self::count(cell, amount);
        // the key is set before the slot names it (Release), so a reader that sees the slot sees the key
        slot.store(index.saturating_add(1), Ordering::Release);
        st.used = index.saturating_add(1);
        st.per_namespace
            .insert(key.namespace, in_ns.saturating_add(1));
        Ok(())
    }

    /// Cuts a checkpoint at `boundary`: at most one sealed checkpoint per namespace with activity since its previous
    /// seal; with `final`, one per namespace seen in this epoch (with no series when it had no new activity). A
    /// namespace already holding [`MAX_UNACKED_CHECKPOINTS`] is not sealed (its counts carry over), except at `final`.
    ///
    /// # Errors
    /// [`EvidenceError`] when a part fails [`evidence::encode`]; nothing is sealed then.
    pub fn seal(
        &self,
        boundary: CheckpointBoundary,
    ) -> Result<Vec<SealedCheckpoint>, EvidenceError> {
        let mut st = lock(&self.seal);
        let used = usize::try_from(lock(&self.insert).used).unwrap_or(0);
        // the snapshot: every series with counts since its last seal, by namespace, in key order
        let mut by_ns: BTreeMap<NamespaceId, Vec<(usize, &SeriesKey, u64, u64)>> = BTreeMap::new();
        for (index, cell) in self.cells.iter().enumerate().take(used) {
            let Some(key) = cell.key.get() else {
                continue;
            };
            let cumulative = cell.cumulative.load(Ordering::Relaxed);
            let base = st.sealed_base.get(index).copied().unwrap_or(0);
            let delta = cumulative.saturating_sub(base);
            if delta > 0 {
                by_ns
                    .entry(key.namespace)
                    .or_default()
                    .push((index, key, delta, cumulative));
            }
        }
        if boundary.r#final {
            for ns in &st.seen {
                by_ns.entry(*ns).or_default();
            }
        }
        let mut out = Vec::new();
        let mut bases = Vec::new();
        for (ns, mut series) in by_ns {
            let pending = st.pending.get(&ns).map_or(0, VecDeque::len);
            if !boundary.r#final && pending >= MAX_UNACKED_CHECKPOINTS {
                continue;
            }
            series.sort_by(|a, b| a.1.cmp(b.1));
            let seq = st.next_seq.get(&ns).copied().unwrap_or(1);
            let parts_n = series.len().div_ceil(MAX_SERIES_PER_PART).max(1);
            let parts_u32 =
                u32::try_from(parts_n).map_err(|_| EvidenceError::Rejected("part/parts"))?;
            let mut parts = Vec::with_capacity(parts_n);
            for part in 0..parts_n {
                let lo = part.saturating_mul(MAX_SERIES_PER_PART);
                let chunk = series
                    .get(lo..series.len().min(lo.saturating_add(MAX_SERIES_PER_PART)))
                    .unwrap_or_default();
                let ckpt = CounterCheckpoint {
                    producer_id: self.producer.id.as_bytes().to_vec(),
                    producer_kind: u32::from(self.producer.kind.code()),
                    producer_index: u32::from(self.producer.index),
                    boot_epoch: pack_epoch(self.producer.epoch),
                    seq,
                    interval_start_ms: boundary.interval_start_ms,
                    interval_end_ms: boundary.interval_end_ms,
                    monotonic_elapsed_ms: boundary.monotonic_elapsed_ms,
                    time_quality: boundary.time_quality,
                    r#final: boundary.r#final,
                    part: u32::try_from(part).map_err(|_| EvidenceError::Rejected("part/parts"))?,
                    parts: parts_u32,
                    topology_generation: boundary.topology_generation,
                    series: chunk
                        .iter()
                        .map(|(_, k, d, c)| series_delta(k, *d, *c))
                        .collect(),
                };
                parts.push(evidence::encode(&MeteringEvidence {
                    schema_version: SCHEMA_VERSION,
                    body: Some(Body::Counter(ckpt)),
                })?);
            }
            bases.extend(series.iter().map(|(i, _, _, c)| (*i, *c)));
            out.push(SealedCheckpoint {
                namespace: ns,
                seq,
                r#final: boundary.r#final,
                series: series.len(),
                parts,
            });
        }
        // every part encoded: the seal takes effect
        for (index, cumulative) in bases {
            if let Some(b) = st.sealed_base.get_mut(index) {
                *b = cumulative;
            }
        }
        for c in &out {
            st.next_seq.insert(c.namespace, c.seq.saturating_add(1));
            st.seen.insert(c.namespace);
            // SEAM-25 INV-BIL-31: kept byte for byte until released
            st.pending
                .entry(c.namespace)
                .or_default()
                .push_back(Pending {
                    sealed_at_ms: boundary.monotonic_now_ms,
                    checkpoint: c.clone(),
                });
        }
        st.last_monotonic_ms = boundary.monotonic_now_ms;
        Ok(out)
    }

    /// The namespace's sealed, unreleased checkpoints, oldest first: the exact bytes a resend carries.
    #[must_use]
    pub fn unappended(&self, namespace: NamespaceId) -> Vec<SealedCheckpoint> {
        lock(&self.seal)
            .pending
            .get(&namespace)
            .map(|q| q.iter().map(|p| p.checkpoint.clone()).collect())
            .unwrap_or_default()
    }

    fn release(&self, namespace: NamespaceId, seq: u64) -> bool {
        let mut st = lock(&self.seal);
        let Some(q) = st.pending.get_mut(&namespace) else {
            return false;
        };
        let before = q.len();
        q.retain(|p| p.checkpoint.seq != seq);
        let released = q.len() != before;
        if q.is_empty() {
            st.pending.remove(&namespace);
        }
        released
    }

    /// Releases checkpoint `seq` of `namespace` after its append committed. `false`: it was not pending (a no-op).
    pub fn acknowledge(&self, namespace: NamespaceId, seq: u64) -> bool {
        // SEAM-25 INV-BIL-31: the caller acknowledges only after the CP-019 commit returned
        self.release(namespace, seq)
    }

    /// Releases checkpoint `seq` of `namespace` with no append, while metering is disabled (owner ruling B1: sealed
    /// checkpoints are inspected, not appended; the disabled range is a `metering-disabled` gap). `false`: it was not
    /// pending (a no-op).
    pub fn discard_unappended(&self, namespace: NamespaceId, seq: u64) -> bool {
        self.release(namespace, seq)
    }

    /// The namespace's §3.22.2 state, from its unreleased checkpoints at the last seal's monotonic time.
    #[must_use]
    pub fn state(&self, namespace: NamespaceId) -> ProducerMeteringState {
        let st = lock(&self.seal);
        let Some(q) = st.pending.get(&namespace) else {
            return ProducerMeteringState::Normal;
        };
        let oldest_age = q
            .front()
            .map_or(0, |p| st.last_monotonic_ms.saturating_sub(p.sealed_at_ms));
        if q.len() >= MAX_UNACKED_CHECKPOINTS || (!q.is_empty() && oldest_age >= MAX_UNACKED_AGE_MS)
        {
            ProducerMeteringState::StopBillable
        } else if q.len() > LAGGING_AFTER {
            ProducerMeteringState::Lagging
        } else {
            ProducerMeteringState::Normal
        }
    }
}

fn series_delta(key: &SeriesKey, delta: u64, cumulative: u64) -> SeriesDelta {
    // SEAM-25 INV-BIL-29: IDs and counts only; no key, name, metadata or content can be carried
    let (principal_id, principal_kind) = match key.principal {
        PrincipalRef::Principal(p) | PrincipalRef::Deleted(p) => {
            (p.as_bytes().to_vec(), PRINCIPAL_KIND_PRINCIPAL)
        }
        PrincipalRef::Anonymous => (Vec::new(), PRINCIPAL_KIND_ANONYMOUS),
    };
    let (binding_id, binding_generation) = key
        .binding
        .map_or((Vec::new(), 0), |(b, g)| (b.as_bytes().to_vec(), g));
    SeriesDelta {
        bucket_id: key
            .bucket
            .map(|b| b.as_bytes().to_vec())
            .unwrap_or_default(),
        principal_id,
        principal_kind,
        binding_id,
        binding_generation,
        meter_ordinal: u32::from(key.meter.0),
        delta,
        cumulative,
    }
}
