//! S6.20 E3b-3: the namespace T1 audit reserve, read before a one-sync PUT is answered (SEAM-18 §3.9 "namespace
//! outbox" reserve; the interim reading of SEAM-03 §3.12's namespace outbox budget, nv-stx5's conditions of 9 November
//! 2026). A one-sync PUT is answered before its T1 `audit.required` event is in the outbox (its event rides the carrier
//! record, E3b-2); this module is what refuses such an answer once the namespace's unsealed T1 work reaches a floor.
//!
//! The reading, per namespace, in events: for every outbox partition `p`,
//! `OutboxPartitionHead[p].next_order − 1 − OutboxConsumer[audit-sealer, p].acked_order`, summed, plus
//! `BenchAck::pending_all`, the places of every bucket the process holds (answered or placed one-sync PUTs whose
//! publication has not finished: each will write one event; never only the buckets this reading has seen, so a new
//! bucket's place counts at once). The tier is `nv_stx_telemetry::audit::reserve::tier_of(used, budget)`, the one
//! SEAM-18 classifier; no second threshold exists here.
//!
//! How the reading is kept (one storage node per namespace, one-sync's own precondition):
//! - **Load.** The sealer's thread loads a namespace the first time the sealer notes it, and again every
//!   [`RELOAD_AFTER`]: all [`PARTITIONS`] heads and `audit-sealer` cursors in ONE metadata transaction (one snapshot,
//!   never piecemeal). An absent head counts 0 events, an absent cursor acked 0. A cursor past its head, or any read
//!   failure, leaves the reading Unknown.
//! - **Increments** come only from the sealer's hooks: `AuditSealer::committed` adds one event to its partition's head
//!   (a publication writes exactly one `audit.required` event). A commit whose position is not known (a publication that
//!   failed naming a reconcile, `publish_failed`, or one the reconcile settled, `committed_somewhere`) marks the
//!   namespace for a reload: it is Unknown until a load that began after the mark lands. Never a guessed +1 or 0.
//! - **Acks** come from the sealer's progress in `run_once`: a committed seal of `p` sets `p`'s acked to the batch's
//!   last outbox position (and its head to at least one past it), so each seal re-reads the truth of that partition.
//!   The sealer seals partitions concurrently (at most one seal of a partition at a time); an ack is a maximum, never
//!   a sum, so acks arriving in any order, or the same ack twice, leave the partition at its newest committed cursor.
//! - A hook that arrives while a load runs is added on top of the loaded values (it may already be in the snapshot: a
//!   double count, the safe direction). An ack that arrives while a load runs is kept too and applied over the loaded
//!   cursor as a maximum (it is a committed cursor, so it is never ahead of the truth), so no ack is lost to a load's
//!   older snapshot. The sealer runs a pass's loads before its seals.
//! - **Kicks.** A refusal at a floor kicks the sealer for the partitions this reading holds unsealed events in
//!   ([`AuditReserve::backlog`]), not for every partition; an Unknown reading kicks every partition.
//!
//! Unknown (never loaded, a load failed, marked for reload, the namespace or bucket table full, or the process in its
//! S6.19 two-sync fallback because more than one storage node serves it) never refuses and never answers one-sync: the
//! PUT goes two-sync, whose W6 commit carries its own event (B6). The cost is availability, never a false-safe ack.
//!
//! What the count covers: every outbox class the sealer passes (`outbox_after` has no class filter: `object.committed`,
//! `gc.handoff` and the rest), so at a load it overcounts audit events, the safe direction. Between a load and the next
//! seal of a partition, an event written by a path that calls no sealer hook is not counted until a seal reads past it
//! or the next reload (at most [`RELOAD_AFTER`]); the classes the load overcounts usually cover it, but that is a bounded
//! under-reading, not a guarantee (reported as a residual of E3b-3).
//!
//! Units, an interim divergence: SEAM-03 §3.12's namespace outbox budget is in BYTES; this reading counts EVENTS. The
//! default budget, [`DEFAULT_BUDGET_EVENTS`] = 256 × `MAX_OUTBOX_READ` = 65,536 events (the config key
//! `one_sync_audit_reserve_events`), bounds the bytes it stands for at most at:
//! - 768 MiB of audit events per namespace (65,536 × 12 KiB, SEAM-18's encoded-event bound);
//! - 1 GiB for everything the count covers (65,536 × 16 KiB, SEAM-03 §3.12's outbox data bound).
//!
//! Two budgets: this T1 tier is SEAM-18's audit reserve. It is NOT OD-BIL-08, SEAM-03's byte headroom behind
//! `MD_OUTBOX_BACKPRESSURE` (deletes, aborts and management events): nothing here counts or spends that headroom, and a
//! background publication CP-019 refuses with `MD_OUTBOX_BACKPRESSURE` stays Pending and is retried (`bench_ack`'s
//! `transient`), never withdrawn. PUT only: DELETE and Complete at mutation-floor are owed (B8).
//!
//! Telemetry: one WARN per tier change of a namespace, carrying `used`, `budget` and `peak_unsealed`, the namespace's
//! peak reading since start. The peak is a tracing field, not a metric: no metric registry row fits it (this tree has no
//! `metrics.v1.yaml` yet). The owed A1 event `tel.audit.reserve_tier_changed` replaces the WARN later (B8).
//!
//! This module exists only in a `bed-config-source` build, as the sealer does.
use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nv_stx_errors::{NvStxError, err};
use nv_stx_metadata::authority::{
    GuardedTxn, MAX_OUTBOX_READ, MetadataAuthority, MetadataScope, OutboxConsumerKey,
    OutboxPartitionHeadKey, TxnOptions,
};
use nv_stx_metadata::records::outbox::{OutboxConsumer, OutboxPartitionHead};
use nv_stx_telemetry::audit::proto::ReserveTier;
use nv_stx_telemetry::audit::reserve::tier_of;
use nv_stx_types::context::RequestContext;
use nv_stx_types::id::{BucketId, NamespaceId};

use super::audit_sealer::{AuditSealer, CONSUMER};
use super::bench_ack::BenchAck;

/// The outbox partitions of a namespace (SEAM-03 `OUTBOX_PARTITIONS`).
pub(crate) const PARTITIONS: u16 = nv_stx_metadata::authority::OUTBOX_PARTITIONS;
/// The default budget in events: one full sealer read of every partition (256 × `MAX_OUTBOX_READ`).
pub(crate) const DEFAULT_BUDGET_EVENTS: u64 = (MAX_OUTBOX_READ as u64).saturating_mul(256);
/// A known reading is reloaded this long after its last load, so a writer that calls no sealer hook is counted again.
pub(crate) const RELOAD_AFTER: Duration = Duration::from_secs(60);
/// Namespaces read (the sealer's own table bound); a namespace past it has no reading: Unknown.
const NAMESPACES_CAP: usize = 1_024;
/// Buckets remembered per namespace for the pending sum; past it the namespace is Unknown.
const BUCKETS_CAP: usize = 4_096;

/// A namespace's (tenant, namespace) bytes, as the sealer keys it.
pub(crate) type NsKey = ([u8; 16], [u8; 16]);

/// The namespace key of `ctx`.
pub(crate) fn ns_key(ctx: &RequestContext) -> NsKey {
    let s = ctx.scope();
    (*s.tenant.as_bytes(), *s.namespace.as_bytes())
}

/// One partition's reading: its head's `next_order` (1 when the head is absent) and its `audit-sealer` cursor.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Part {
    pub(crate) next: u64,
    pub(crate) acked: u64,
}

impl Part {
    fn unsealed(self) -> u64 {
        self.next.saturating_sub(1).saturating_sub(self.acked)
    }
}

/// What the reserve says about a PUT about to be answered one-sync.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Known and above the floors (`normal` or `warn`): one-sync may answer.
    Below(ReserveTier),
    /// Known and at `mutation-floor` or `recovery-floor`: the PUT is refused (`TEL_AUDIT_RESERVE_FULL`).
    Floor(ReserveTier),
    /// No reading: the PUT goes two-sync (never refused, never answered one-sync).
    Unknown,
}

impl Verdict {
    pub(crate) fn is_floor(self) -> bool {
        matches!(self, Self::Floor(_))
    }
}

/// A load in flight: the reload epoch it began at, the head increments the hooks made since it began, and the newest
/// cursor each partition's committed seals acked since it began (0: none).
#[derive(Debug)]
struct Load {
    epoch: u64,
    added: Vec<u64>,
    acked: Vec<u64>,
}

#[derive(Debug)]
struct Reading {
    namespace: NamespaceId,
    /// `None`: Unknown.
    parts: Option<Vec<Part>>,
    /// Bumped by every commit whose position is not known; a load that began at an older epoch does not make the
    /// reading known.
    epoch: u64,
    loading: Option<Load>,
    loaded_at: Option<Instant>,
    buckets: BTreeSet<BucketId>,
    buckets_full: bool,
    /// The tier last reported (the WARN on change).
    tier: Option<ReserveTier>,
    peak: u64,
    /// The pending sum the last verdict read (the tier reported between verdicts).
    last_pending: u64,
    /// measurement-only: `used` over the profile's interval (`reserve_prof`; off: never recorded).
    prof: super::reserve_prof::Used,
}

impl Reading {
    fn new(namespace: NamespaceId) -> Self {
        Self {
            namespace,
            parts: None,
            epoch: 0,
            loading: None,
            loaded_at: None,
            buckets: BTreeSet::new(),
            buckets_full: false,
            tier: None,
            peak: 0,
            last_pending: 0,
            prof: super::reserve_prof::Used::default(),
        }
    }

    fn unsealed(&self) -> Option<u64> {
        self.parts
            .as_ref()
            .map(|ps| ps.iter().fold(0u64, |n, p| n.saturating_add(p.unsealed())))
    }

    fn note_bucket(&mut self, bucket: BucketId) {
        if !self.buckets.contains(&bucket) {
            if self.buckets.len() >= BUCKETS_CAP {
                self.buckets_full = true;
            } else {
                self.buckets.insert(bucket);
            }
        }
    }

    /// Records `used` and reports a tier change (one WARN), with the peak.
    fn observe(&mut self, used: u64, budget: u64) -> ReserveTier {
        let tier = tier_of(used, budget);
        self.peak = self.peak.max(used);
        self.prof.record(used);
        if self.tier != Some(tier) {
            if self.tier.is_some() || tier != ReserveTier::Normal {
                tracing::warn!(
                    namespace = %self.namespace,
                    tier = ?tier,
                    was = ?self.tier,
                    used,
                    budget,
                    peak_unsealed = self.peak,
                    "audit reserve: the namespace's T1 reserve changed tier (one-sync PUTs are refused at \
                     mutation-floor and below)"
                );
            }
            self.tier = Some(tier);
        }
        tier
    }

    fn report(&mut self, budget: u64) {
        if let Some(n) = self.unsealed() {
            let used = n.saturating_add(self.last_pending);
            self.observe(used, budget);
        }
    }
}

/// The per-namespace readings of the process's T1 audit reserve (module doc). Owned by the `AuditSealer`, whose
/// hooks and thread keep it.
#[derive(Debug)]
pub(crate) struct AuditReserve {
    budget: AtomicU64,
    readings: Mutex<HashMap<NsKey, Reading>>,
    /// TEST ONLY: a namespace first seen is known at once with this many unsealed events in partition 0.
    #[cfg(test)]
    preload: Mutex<Option<u64>>,
}

impl Default for AuditReserve {
    fn default() -> Self {
        Self::new(DEFAULT_BUDGET_EVENTS)
    }
}

impl AuditReserve {
    pub(crate) fn new(budget: u64) -> Self {
        Self {
            budget: AtomicU64::new(budget),
            readings: Mutex::new(HashMap::new()),
            #[cfg(test)]
            preload: Mutex::new(None),
        }
    }

    /// The budget in events.
    pub(crate) fn budget(&self) -> u64 {
        self.budget.load(Ordering::Relaxed)
    }

    /// Sets the budget (the start's config key `one_sync_audit_reserve_events`).
    pub(crate) fn set_budget(&self, budget: u64) {
        self.budget.store(budget, Ordering::Relaxed);
        tracing::info!(
            budget_events = budget,
            "audit reserve: the namespace T1 reserve budget (events; interim for SEAM-03's byte budget)"
        );
    }

    fn with<T>(&self, f: impl FnOnce(&mut HashMap<NsKey, Reading>) -> T) -> Option<T> {
        self.readings.lock().ok().map(|mut r| f(&mut r))
    }

    /// The reading of `ctx`'s namespace, created (Unknown) when first seen and the table has room.
    fn entry<'m>(
        &self,
        m: &'m mut HashMap<NsKey, Reading>,
        ctx: &RequestContext,
    ) -> Option<&'m mut Reading> {
        let key = ns_key(ctx);
        if !m.contains_key(&key) {
            if m.len() >= NAMESPACES_CAP {
                return None;
            }
            let r = Reading::new(ctx.scope().namespace);
            #[cfg(test)]
            let r = self.preloaded(r);
            m.insert(key, r);
        }
        m.get_mut(&key)
    }

    /// Notes `bucket` of `ctx`'s namespace (its pending PUTs count), creating the reading when first seen.
    pub(crate) fn note(&self, ctx: &RequestContext, bucket: BucketId) {
        self.with(|m| {
            if let Some(r) = self.entry(m, ctx) {
                r.note_bucket(bucket);
            }
        });
    }

    /// The sealer's `committed` hook: one `audit.required` event committed in `partition`.
    pub(crate) fn committed(&self, ctx: &RequestContext, bucket: BucketId, partition: u16) {
        super::reserve_prof::arrived();
        let budget = self.budget();
        self.with(|m| {
            let Some(r) = self.entry(m, ctx) else { return };
            r.note_bucket(bucket);
            let i = usize::from(partition);
            if let Some(p) = r.parts.as_mut().and_then(|ps| ps.get_mut(i)) {
                p.next = p.next.saturating_add(1);
            }
            // a hook during a load may be in its snapshot too; counted twice, never missed
            if let Some(a) = r.loading.as_mut().and_then(|l| l.added.get_mut(i)) {
                *a = a.saturating_add(1);
            }
            r.report(budget);
        });
    }

    /// A commit of `ctx`'s namespace landed, or may have, at a position nobody knows: Unknown until a reload lands.
    pub(crate) fn ambiguous(&self, ctx: &RequestContext, bucket: BucketId) {
        super::reserve_prof::ambiguous();
        self.with(|m| {
            let Some(r) = self.entry(m, ctx) else { return };
            r.note_bucket(bucket);
            Self::unknown(r);
        });
    }

    /// `r` turns Unknown: its pending load is stale (a new epoch) and its reading is dropped.
    fn unknown(r: &mut Reading) {
        r.epoch = r.epoch.wrapping_add(1);
        if r.parts.take().is_some() {
            tracing::info!(
                namespace = %r.namespace,
                "audit reserve: a commit at an unknown outbox position; the namespace is Unknown (two-sync) until its \
                 reload lands"
            );
        }
    }

    /// TEST ONLY: [`Self::ambiguous`] for every known namespace (a commit at an unknown position between two checks).
    #[cfg(test)]
    pub(crate) fn ambiguous_all(&self) {
        self.with(|m| m.values_mut().for_each(Self::unknown));
    }

    /// The sealer's progress: a committed seal of `partition` acked it up to `last_order`. A maximum: an older or a
    /// repeated ack moves nothing, and one that lands during a load is applied over the load's snapshot.
    pub(crate) fn sealed(&self, ns: NsKey, partition: u16, last_order: u64) {
        let budget = self.budget();
        self.with(|m| {
            let Some(r) = m.get_mut(&ns) else { return };
            let i = usize::from(partition);
            if let Some(p) = r.parts.as_mut().and_then(|ps| ps.get_mut(i)) {
                p.acked = p.acked.max(last_order);
                p.next = p.next.max(last_order.saturating_add(1));
            }
            if let Some(a) = r.loading.as_mut().and_then(|l| l.acked.get_mut(i)) {
                *a = (*a).max(last_order);
            }
            r.report(budget);
        });
    }

    /// The partitions of `ns` this reading holds unsealed events in (the refusal kick's), in order; `None` when the
    /// reading is Unknown or the namespace unseen (the kick then queues every partition).
    pub(crate) fn backlog(&self, ns: NsKey) -> Option<Vec<u16>> {
        self.with(|m| {
            m.get(&ns).and_then(|r| r.parts.as_ref()).map(|ps| {
                (0..PARTITIONS)
                    .zip(ps)
                    .filter(|(_, p)| p.unsealed() > 0)
                    .map(|(i, _)| i)
                    .collect()
            })
        })
        .flatten()
    }

    /// Whether the sealer should load `ns` now: Unknown, or known for [`RELOAD_AFTER`], and no load in flight.
    pub(crate) fn due(&self, ns: NsKey, now: Instant) -> bool {
        self.with(|m| {
            m.get(&ns).is_some_and(|r| {
                r.loading.is_none()
                    && (r.parts.is_none()
                        || r.loaded_at
                            .is_none_or(|at| now.saturating_duration_since(at) >= RELOAD_AFTER))
            })
        })
        .unwrap_or(false)
    }

    /// Starts a load of `ns` (called before the load's transaction begins): its epoch.
    pub(crate) fn begin_load(&self, ns: NsKey) -> Option<u64> {
        self.with(|m| {
            m.get_mut(&ns).map(|r| {
                r.loading = Some(Load {
                    epoch: r.epoch,
                    added: vec![0; usize::from(PARTITIONS)],
                    acked: vec![0; usize::from(PARTITIONS)],
                });
                r.epoch
            })
        })
        .flatten()
    }

    /// Ends the load of `ns` begun at `epoch` with what it read. Known only when it read and no commit at an unknown
    /// position was noted since it began; else Unknown (a failure says so once). Whether it landed known.
    pub(crate) fn end_load(
        &self,
        ns: NsKey,
        epoch: u64,
        read: Result<Vec<Part>, NvStxError>,
        now: Instant,
    ) -> bool {
        let budget = self.budget();
        self.with(|m| {
            let Some(r) = m.get_mut(&ns) else {
                return false;
            };
            let Some(load) = r.loading.take() else {
                return false;
            };
            match read {
                Ok(mut parts) if load.epoch == epoch && r.epoch == epoch => {
                    for ((p, a), k) in parts.iter_mut().zip(load.added).zip(load.acked) {
                        p.next = p.next.saturating_add(a);
                        // a seal committed during the load: its cursor may be newer than the snapshot's
                        p.acked = p.acked.max(k);
                        p.next = p.next.max(k.saturating_add(1));
                    }
                    // measurement-only: how far the load moved a known reading (suspect C: a reload raising it)
                    let before = r.unsealed();
                    r.parts = Some(parts);
                    if let (Some(b), Some(a)) = (before, r.unsealed()) {
                        super::reserve_prof::load_moved(b, a);
                    }
                    r.loaded_at = Some(now);
                    tracing::debug!(
                        namespace = %r.namespace,
                        unsealed = r.unsealed().unwrap_or(0),
                        "audit reserve: the namespace's T1 reading loaded"
                    );
                    r.report(budget);
                    true
                }
                Ok(_) => {
                    r.parts = None;
                    false
                }
                Err(e) => {
                    r.parts = None;
                    // SEAM-18 INV-TEL-02: an unreadable reserve never lets a PUT be answered before its audit row
                    tracing::warn!(
                        namespace = %r.namespace,
                        code = %e.code(),
                        "audit reserve: the namespace's T1 reading did not load; Unknown (its PUTs take two-sync)"
                    );
                    false
                }
            }
        })
        .unwrap_or(false)
    }

    /// The verdict for a PUT of `bucket` in `ctx`'s namespace. `pending` sums the unfinished one-sync places of every
    /// bucket the process holds places for (`BenchAck::pending_all`, never only the buckets seen here); `own` is the
    /// asking PUT's own place, if it holds one (the re-check before the answer), which is not counted against itself.
    /// `two_sync`: the process is in its S6.19 fallback (Unknown).
    pub(crate) fn verdict(
        &self,
        ctx: &RequestContext,
        bucket: BucketId,
        pending: impl FnOnce() -> u64,
        own: u64,
        two_sync: bool,
    ) -> Verdict {
        let snapshot = self.with(|m| {
            let r = self.entry(m, ctx)?;
            r.note_bucket(bucket);
            match (r.unsealed(), r.buckets_full) {
                (Some(n), false) if !two_sync => Some(n),
                _ => None,
            }
        });
        let Some(Some(unsealed)) = snapshot else {
            super::reserve_prof::verdict(false, true);
            return Verdict::Unknown;
        };
        let pending = pending();
        super::reserve_prof::pending_seen(pending);
        let used = unsealed.saturating_add(pending).saturating_sub(own);
        let budget = self.budget();
        let tier = self
            .with(|m| {
                m.get_mut(&ns_key(ctx)).map(|r| {
                    r.last_pending = pending.saturating_sub(own);
                    r.observe(used, budget)
                })
            })
            .flatten()
            .unwrap_or_else(|| tier_of(used, budget));
        let verdict = match tier {
            ReserveTier::MutationFloor | ReserveTier::RecoveryFloor => Verdict::Floor(tier),
            _ => Verdict::Below(tier),
        };
        super::reserve_prof::verdict(verdict.is_floor(), false);
        verdict
    }

    /// measurement-only (`reserve_prof`): each namespace's `used` over the interval `(namespace, min, max, last)`, for
    /// the namespaces observed in it, and a reset.
    pub(crate) fn prof_take(&self) -> Vec<(NamespaceId, u64, u64, u64)> {
        self.with(|m| {
            m.values_mut()
                .filter_map(|r| {
                    r.prof
                        .take()
                        .map(|(min, max, last)| (r.namespace, min, max, last))
                })
                .collect()
        })
        .unwrap_or_default()
    }

    /// TEST ONLY: `r` known at once when a preload is set ([`Self::preload`]).
    #[cfg(test)]
    fn preloaded(&self, mut r: Reading) -> Reading {
        if let Some(n) = self.preload.lock().ok().and_then(|p| *p) {
            let mut parts = vec![Part { next: 1, acked: 0 }; usize::from(PARTITIONS)];
            if let Some(p0) = parts.first_mut() {
                p0.next = n.saturating_add(1);
            }
            r.parts = Some(parts);
            r.loaded_at = Some(Instant::now());
        }
        r
    }

    /// TEST ONLY: every namespace first seen from now on is known at once with `unsealed` events (partition 0).
    #[cfg(test)]
    pub(crate) fn preload(&self, unsealed: u64) {
        if let Ok(mut p) = self.preload.lock() {
            *p = Some(unsealed);
        }
    }

    /// TEST ONLY: `n` more unsealed events in partition 0 of every known namespace (a commit between two checks).
    #[cfg(test)]
    pub(crate) fn grow_all(&self, n: u64) {
        self.with(|m| {
            for r in m.values_mut() {
                if let Some(p) = r.parts.as_mut().and_then(|ps| ps.first_mut()) {
                    p.next = p.next.saturating_add(n);
                }
            }
        });
    }

    /// TEST ONLY: partition `p`'s reading in `ns` (`None`: Unknown or unseen).
    #[cfg(test)]
    pub(crate) fn part(&self, ns: NsKey, p: u16) -> Option<Part> {
        self.with(|m| {
            m.get(&ns)
                .and_then(|r| r.parts.as_ref())
                .and_then(|ps| ps.get(usize::from(p)).copied())
        })
        .flatten()
    }

    /// TEST ONLY: the reading of `ns` in events (`None`: Unknown or unseen).
    #[cfg(test)]
    pub(crate) fn unsealed(&self, ns: NsKey) -> Option<u64> {
        self.with(|m| m.get(&ns).and_then(Reading::unsealed))
            .flatten()
    }
}

/// The check a one-sync PUT runs before its place (`route_put::bench_permit`) and again before its answer
/// (`PutExec::early_answer`, immediately before the carrier's flush, so a refusal leaves no durable carrier): the
/// sealer's reserve, with the process's pending places.
#[derive(Clone, Debug)]
pub(crate) struct ReserveCheck {
    sealer: Arc<AuditSealer>,
    ack: Arc<BenchAck>,
}

impl ReserveCheck {
    /// The check of `ack`'s start, when its host set a sealer (`None`: no reserve is read, the bench path alone).
    pub(crate) fn of(ack: &Arc<BenchAck>) -> Option<Self> {
        ack.sealer().map(|sealer| Self {
            sealer: Arc::clone(sealer),
            ack: Arc::clone(ack),
        })
    }

    /// The verdict for a PUT of `bucket` in `ctx`'s namespace, not counting `own` places of its own.
    pub(crate) fn verdict(&self, ctx: &RequestContext, bucket: BucketId, own: u64) -> Verdict {
        self.sealer.reserve().verdict(
            ctx,
            bucket,
            || self.ack.pending_all(),
            own,
            self.ack.two_sync_everywhere(),
        )
    }

    /// The sealer kick after a refusal: the namespace's partitions with unsealed events queued, so the reserve drains.
    pub(crate) fn kick(&self, ctx: &RequestContext, bucket: BucketId) {
        self.sealer.kick(ctx, bucket);
    }
}

/// What the namespace's T1 reserve lets a one-sync CompleteMultipartUpload do (B8 for Complete, nv-stx6's finding of 11
/// November 2026: #1804's one-sync Complete answered with no reserve read). q150 P1: every data-path build, as the
/// one-sync Complete; a product start arms no sealer, so it answers [`CompleteGate::OneSync`].
#[derive(Debug)]
pub(crate) enum CompleteGate {
    /// Below the floors (or no sealer on this start): the Complete may take its place and answer one-sync.
    OneSync,
    /// No reading: the Complete takes the two-sync path (never refused, never answered one-sync).
    TwoSync,
    /// At `mutation-floor` or worse: refused `TEL_AUDIT_RESERVE_FULL` (`Effect::None`), before any place or carrier.
    Refused(NvStxError),
}

/// The reserve step of a one-sync Complete of `bucket` in `ctx`'s namespace, at the point a one-sync PUT takes its own
/// (`route_put::bench_permit`): before the key's place, so a refusal leaves no place, carrier, marker or version, and
/// the sealer is kicked so the reserve drains. Unknown counts a fallback and goes two-sync, as a PUT's.
pub(crate) fn complete_gate(
    ack: &Arc<BenchAck>,
    ctx: &RequestContext,
    bucket: BucketId,
) -> CompleteGate {
    let reserve = ReserveCheck::of(ack);
    match reserve.as_ref().map(|c| c.verdict(ctx, bucket, 0)) {
        // SEAM-18 INV-TEL-02: refused before any side effect, never answered ahead of an audit event the reserve
        // cannot admit
        Some(Verdict::Floor(_)) => {
            ack.fell_back();
            if let Some(c) = &reserve {
                c.kick(ctx, bucket);
            }
            CompleteGate::Refused(
                NvStxError::builder(nv_stx_errors::tel::TEL_AUDIT_RESERVE_FULL).build(),
            )
        }
        Some(Verdict::Unknown) => {
            ack.fell_back();
            CompleteGate::TwoSync
        }
        Some(Verdict::Below(_)) | None => CompleteGate::OneSync,
    }
}

/// Reads every partition's head and `audit-sealer` cursor of `scope`'s namespace in ONE transaction (one snapshot),
/// then rolls it back. An absent head is `next` 1 (0 events), an absent cursor acked 0.
///
/// # Errors
/// The store's failure, or `ERR_INTERNAL` for a cursor past its head (never read as 0).
pub(crate) async fn read_parts<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
) -> Result<Vec<Part>, NvStxError> {
    let heads: Vec<OutboxPartitionHeadKey> = (0..PARTITIONS)
        .map(|partition| OutboxPartitionHeadKey { partition })
        .collect();
    let cursors: Vec<OutboxConsumerKey> = (0..PARTITIONS)
        .map(|partition| OutboxConsumerKey {
            consumer_id: CONSUMER.into(),
            partition,
        })
        .collect();
    let mut t = md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    // both row families at one start timestamp, never piecemeal
    let h = t.get_many::<OutboxPartitionHead>(&heads, false).await;
    let c = match &h {
        Ok(_) => Some(t.get_many::<OutboxConsumer>(&cursors, false).await),
        Err(_) => None,
    };
    let _ = t.rollback().await;
    let h = h?;
    let c = c.ok_or_else(|| NvStxError::builder(err::ERR_INTERNAL).build())??;
    if h.len() != heads.len() || c.len() != cursors.len() {
        return Err(NvStxError::builder(err::ERR_INTERNAL).build());
    }
    h.into_iter()
        .zip(c)
        .map(|(h, c)| {
            let next = h.map_or(1, |v| v.record.next_order);
            let acked = c.map_or(0, |v| v.record.acked_order);
            if acked > next.saturating_sub(1) {
                tracing::warn!(
                    next,
                    acked,
                    "audit reserve: a sealer cursor is past its head"
                );
                return Err(NvStxError::builder(err::ERR_INTERNAL).build());
            }
            Ok(Part { next, acked })
        })
        .collect()
}

// the unit tests over the sealer's in-memory metadata double
#[cfg(feature = "bed-config-source")]
#[cfg(test)]
mod tests;
