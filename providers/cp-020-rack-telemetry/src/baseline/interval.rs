//! Checkpoint-only interval close (SEAM-18 §3.21, rulings R1 and R2).
//!
//! Interval `k` closes at its collection deadline, `interval_end + 400 ms`, measured on the caller's monotonic
//! instants. Only NVTC checkpoints for `k` that arrived by the deadline count for `k`, however late the close itself
//! runs. A collector expected for `k` with no checkpoint by then is listed `missing`. Its late checkpoint repairs
//! cumulative state before the next interval's rates are taken, and is never relabelled as current for `k` (MVP §16
//! L1163): a closed view never changes.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::Instant;

use nv_stx_telemetry::live::frames::{Entry, NvtcFrame};
use nv_stx_telemetry::live::rate::{CounterPoint, RateOutcome, rate};
use nv_stx_telemetry::live::traffic::{ByteBasis, CounterKey, TrafficClass, TransferPurpose};
use serde_json::{Value, json};

use super::Scope;

/// How a view's rate was derived (SEAM-18 §3.23).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Completeness {
    /// A rate over the block's own interval.
    Complete,
    /// An average over an interval spanning missed ticks.
    GapAverage,
    /// A new series starts: no rate across the boundary.
    Reset,
    /// No measurable basis; never shown as zero.
    Unavailable,
}

impl Completeness {
    /// The wire name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::GapAverage => "gap_average",
            Self::Reset => "reset",
            Self::Unavailable => "unavailable",
        }
    }
}

/// One measured edge of a view: a counter of one producer block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Edge {
    /// The block's `ProducerId` bytes.
    pub producer: [u8; 16],
    /// The counter's key (source, destination, class, purpose, transport, basis, level).
    pub key: CounterKey,
    /// The rate, when one is derivable.
    pub bytes_per_s: Option<u64>,
    /// The cumulative value at the end of the block's interval.
    pub cumulative: u64,
    /// How the rate was derived.
    pub completeness: Completeness,
}

/// The closed view of one interval for one scope. It never changes after the close.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct View {
    /// The interval index (the collectors' `checkpoint_seq`).
    pub seq: u64,
    /// Collectors expected for this interval in this scope.
    pub expected: u32,
    /// Expected collectors whose checkpoint arrived by the deadline.
    pub reporting: u32,
    /// Expected collectors with no checkpoint by the deadline, ascending.
    pub missing: Vec<[u8; 16]>,
    /// Edges from the on-time checkpoints only.
    pub edges: Vec<Edge>,
}

/// The wire code of a traffic class (SEAM-18 §3.16; the codes are append-only). A class this build does not know
/// cannot decode, so the fallback is unreachable from a decoded frame.
fn class_code(c: TrafficClass) -> u8 {
    match c {
        TrafficClass::UploadRelay => 1,
        TrafficClass::GetResultRelay => 2,
        TrafficClass::EncodedChunkFetch => 3,
        TrafficClass::ReplicaWrite => 4,
        TrafficClass::EcFragment => 5,
        TrafficClass::MetadataControl => 6,
        TrafficClass::ExternalBackupExport => 7,
        TrafficClass::ClientIngressEgress => 8,
        _ => u8::MAX,
    }
}

/// The wire code of a transfer purpose (SEAM-18 §3.16).
fn purpose_code(p: TransferPurpose) -> u8 {
    match p {
        TransferPurpose::Unspecified => 0,
        TransferPurpose::Foreground => 1,
        TransferPurpose::Repair => 2,
        TransferPurpose::Rebalance => 3,
        TransferPurpose::Backup => 4,
        TransferPurpose::Export => 5,
        _ => u8::MAX,
    }
}

/// The wire code of a byte basis (SEAM-18 §3.16).
fn basis_code(b: ByteBasis) -> u8 {
    match b {
        ByteBasis::Logical => 1,
        ByteBasis::Payload => 2,
        ByteBasis::Link => 3,
        _ => u8::MAX,
    }
}

fn hex(b: &[u8; 16]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(32);
    for x in b {
        s.push(char::from(D[usize::from(x >> 4)]));
        s.push(char::from(D[usize::from(x & 0x0f)]));
    }
    s
}

impl View {
    /// The compact JSON form a resume carries: u64 values as decimal strings, IDs as 32 lowercase hex digits, and
    /// each edge as `{p, s, d, c, u, t, b, r, v, q}` (producer, src, dst, class, purpose, transport, basis,
    /// bytes_per_s or null, cumulative, completeness).
    #[must_use]
    pub fn to_json(&self) -> Value {
        let edges: Vec<Value> = self
            .edges
            .iter()
            .map(|e| {
                json!({
                    "p": hex(&e.producer), "s": e.key.src_ix, "d": e.key.dst_ix,
                    "c": class_code(e.key.class), "u": purpose_code(e.key.purpose),
                    "t": e.key.transport, "b": basis_code(e.key.basis),
                    "r": e.bytes_per_s.map(|v| v.to_string()),
                    "v": e.cumulative.to_string(), "q": e.completeness.as_str(),
                })
            })
            .collect();
        json!({
            "seq": self.seq.to_string(),
            "expected": self.expected,
            "reporting": self.reporting,
            "missing": self.missing.iter().map(hex).collect::<Vec<_>>(),
            "edges": edges,
        })
    }

    /// The size of [`View::to_json`] encoded, which the ring's byte cap counts.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        serde_json::to_vec(&self.to_json()).map_or(0, |v| v.len())
    }
}

/// A checkpoint waiting for its interval to close, stamped with the caller's arrival instant.
#[derive(Debug)]
struct Pending {
    arrived: Instant,
    frame: NvtcFrame,
    /// The checkpoint's encoded size, counted against the pending byte budget.
    bytes: usize,
    /// Counter series it may add, reserved against the series cap until it leaves the queue.
    new_series: usize,
    /// Edges it may add to the view of each of its scopes for its interval, reserved against the per-view cap.
    edges: Vec<(Scope, usize)>,
}

/// One applied counter point and the interval whose close last applied its series.
#[derive(Clone, Copy, Debug)]
struct Applied {
    point: CounterPoint,
    touched: u64,
}

/// One expected collector: the first interval it is expected for and the last interval it sent.
#[derive(Clone, Copy, Debug)]
struct Seen {
    first: u64,
    last: u64,
}

/// The edges reserved for the view of one (scope, interval). A view takes one checkpoint per (collector, subset), so
/// each sender reserves the most edges any of its queued checkpoints carries there, and a retransmission adds nothing.
#[derive(Debug, Default)]
struct EdgeReserve {
    total: usize,
    by_sender: HashMap<([u8; 16], u16), usize>,
}

/// The identity of one cumulative counter, per scope (SEAM-18 INV-TEL-09: scopes never share a series).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct PointKey {
    scope: Scope,
    producer: [u8; 16],
    key: CounterKey,
}

/// The interval closer: pending checkpoints, the cumulative state they built, and the collectors expected per scope.
///
/// Every map here is bounded (SEAM-18 INV-TEL-26): the baseline checks the caps before it queues a checkpoint, a
/// collector or counter series idle for `idle` intervals is pruned, and [`Closer::apply`] never grows `applied` past
/// `max_series` even if pruning freed a key a queued checkpoint had counted on.
#[derive(Debug)]
pub struct Closer {
    inbox: Vec<Pending>,
    applied: HashMap<PointKey, Applied>,
    /// Per scope, each collector expected there. A scope stays once known (bounded by the scope cap).
    expected: BTreeMap<Scope, BTreeMap<[u8; 16], Seen>>,
    /// Collectors over all scopes.
    collectors: usize,
    /// Encoded bytes of the queued checkpoints.
    pending_bytes: usize,
    /// Series the queued checkpoints may add.
    pending_series: usize,
    /// Edges the queued checkpoints may add to the view of (scope, interval).
    pending_edges: HashMap<(Scope, u64), EdgeReserve>,
    max_series: usize,
    idle: u64,
}

/// What one close produced.
#[derive(Debug, Default)]
pub struct Closed {
    /// One view per scope with an expected collector, in scope order.
    pub views: Vec<(Scope, View)>,
    /// Late checkpoints applied to cumulative state only.
    pub late_applied: u64,
}

impl Closer {
    /// An empty closer holding at most `max_series` counter series, pruning what is idle for `idle` intervals.
    #[must_use]
    pub fn new(max_series: usize, idle: u64) -> Self {
        Self {
            inbox: Vec::new(),
            applied: HashMap::new(),
            expected: BTreeMap::new(),
            collectors: 0,
            pending_bytes: 0,
            pending_series: 0,
            pending_edges: HashMap::new(),
            max_series,
            idle: idle.max(1),
        }
    }

    /// Checkpoints waiting.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.inbox.len()
    }

    /// Encoded bytes of the checkpoints waiting.
    #[must_use]
    pub fn pending_bytes(&self) -> usize {
        self.pending_bytes
    }

    /// Counter series held.
    #[must_use]
    pub fn series(&self) -> usize {
        self.applied.len()
    }

    /// Series held plus those the queued checkpoints may add: the figure the series cap is checked against.
    #[must_use]
    pub fn reserved_series(&self) -> usize {
        self.applied.len().saturating_add(self.pending_series)
    }

    /// Collectors expected, over all scopes.
    #[must_use]
    pub fn collectors(&self) -> usize {
        self.collectors
    }

    /// Collectors expected in `scope`.
    #[must_use]
    pub fn collectors_in(&self, scope: &Scope) -> usize {
        self.expected.get(scope).map_or(0, BTreeMap::len)
    }

    /// Whether `collector` is expected in `scope`.
    #[must_use]
    pub fn is_expected(&self, scope: &Scope, collector: &[u8; 16]) -> bool {
        self.expected
            .get(scope)
            .is_some_and(|m| m.contains_key(collector))
    }

    /// The distinct counter series of `frame`'s sections in `scopes` that are not held yet.
    #[must_use]
    pub fn new_series(&self, frame: &NvtcFrame, scopes: &[Scope]) -> usize {
        let mut fresh: std::collections::HashSet<PointKey> = std::collections::HashSet::new();
        for s in &frame.sections {
            let scope = Scope {
                tenant: s.tenant_id,
                namespace: s.namespace_id,
            };
            if !scopes.contains(&scope) {
                continue;
            }
            for b in &s.blocks {
                for e in &b.entries {
                    if CounterPoint::from_entry(b, e).is_none() {
                        continue;
                    }
                    let key = point_key(scope, &b.producer_id, e);
                    if !self.applied.contains_key(&key) {
                        fresh.insert(key);
                    }
                }
            }
        }
        fresh.len()
    }

    /// Drops every collector and counter series not seen or applied since `k - idle` (after closing `k`).
    pub fn prune(&mut self, k: u64, idle: u64) {
        let idle = idle.max(1);
        self.applied
            .retain(|_, a| k.saturating_sub(a.touched) < idle);
        let mut collectors = 0usize;
        for m in self.expected.values_mut() {
            m.retain(|_, seen| k.saturating_sub(seen.last) < idle);
            collectors = collectors.saturating_add(m.len());
        }
        self.collectors = collectors;
    }

    /// Takes `p` out of the queue's byte and series accounting.
    fn release(&mut self, p: &Pending) {
        self.pending_bytes = self.pending_bytes.saturating_sub(p.bytes);
        self.pending_series = self.pending_series.saturating_sub(p.new_series);
        // every queued checkpoint of interval k leaves the queue in the same close (on time or late), so the view's
        // whole reservation goes with the first of them
        for (s, _) in &p.edges {
            self.pending_edges.remove(&(*s, p.frame.checkpoint_seq));
        }
    }

    /// The edges `frame` could add to the view of each scope in `scopes` (every cumulative counter of its sections
    /// there; duplicates count, so this is an upper bound).
    #[must_use]
    pub fn frame_edges(&self, frame: &NvtcFrame, scopes: &[Scope]) -> Vec<(Scope, usize)> {
        let mut out: Vec<(Scope, usize)> = Vec::new();
        for s in &frame.sections {
            let scope = Scope {
                tenant: s.tenant_id,
                namespace: s.namespace_id,
            };
            if !scopes.contains(&scope) {
                continue;
            }
            let n = s
                .blocks
                .iter()
                .map(|b| {
                    b.entries
                        .iter()
                        .filter(|e| CounterPoint::from_entry(b, e).is_some())
                        .count()
                })
                .fold(0usize, usize::saturating_add);
            match out.iter_mut().find(|(o, _)| *o == scope) {
                Some((_, m)) => *m = m.saturating_add(n),
                None => out.push((scope, n)),
            }
        }
        out
    }

    /// The edges the view of (`scope`, `k`) could hold once a checkpoint of `sender` (collector, subset) carrying `n`
    /// edges there is queued as well.
    #[must_use]
    pub fn view_edges_with(
        &self,
        scope: &Scope,
        k: u64,
        sender: ([u8; 16], u16),
        n: usize,
    ) -> usize {
        let Some(r) = self.pending_edges.get(&(*scope, k)) else {
            return n;
        };
        let held = r.by_sender.get(&sender).copied().unwrap_or(0);
        r.total.saturating_sub(held).saturating_add(held.max(n))
    }

    /// Whether `scope` is known (has an expected collector).
    #[must_use]
    pub fn knows(&self, scope: &Scope) -> bool {
        self.expected.contains_key(scope)
    }

    /// Scopes known.
    #[must_use]
    pub fn scopes(&self) -> usize {
        self.expected.len()
    }

    /// The known scopes, in order.
    #[must_use]
    pub fn scope_list(&self) -> Vec<Scope> {
        self.expected.keys().copied().collect()
    }

    /// Forgets `scope`: its expected collectors and its counter series (slice 2, S4). Queued checkpoints keep their
    /// sections, which no longer apply anywhere unless the scope is admitted again.
    pub fn free_scope(&mut self, scope: &Scope) {
        if let Some(m) = self.expected.remove(scope) {
            self.collectors = self.collectors.saturating_sub(m.len());
        }
        self.applied.retain(|k, _| k.scope != *scope);
    }

    /// Queues an accepted checkpoint of `bytes` encoded bytes that may add `new_series` counter series, and records
    /// its collector as expected in `scopes` from its interval on. The caller has checked every cap.
    pub fn queue(
        &mut self,
        frame: NvtcFrame,
        arrived: Instant,
        scopes: &[Scope],
        bytes: usize,
        new_series: usize,
        edges: Vec<(Scope, usize)>,
    ) {
        let k = frame.checkpoint_seq;
        let sender = (frame.collector_id, frame.subset_index);
        for (s, n) in &edges {
            let r = self.pending_edges.entry((*s, k)).or_default();
            let held = r.by_sender.entry(sender).or_default();
            if *n > *held {
                r.total = r.total.saturating_add(*n - *held);
                *held = *n;
            }
        }
        for s in scopes {
            let m = self.expected.entry(*s).or_default();
            match m.get_mut(&frame.collector_id) {
                Some(seen) => {
                    seen.first = seen.first.min(k);
                    seen.last = seen.last.max(k);
                }
                None => {
                    m.insert(frame.collector_id, Seen { first: k, last: k });
                    self.collectors = self.collectors.saturating_add(1);
                }
            }
        }
        self.pending_bytes = self.pending_bytes.saturating_add(bytes);
        self.pending_series = self.pending_series.saturating_add(new_series);
        self.inbox.push(Pending {
            arrived,
            frame,
            bytes,
            new_series,
            edges,
        });
    }

    /// Applies `frame`'s counters to cumulative state while closing interval `k`.
    fn apply(&mut self, frame: &NvtcFrame, k: u64) {
        for s in frame.sections.iter() {
            let scope = Scope {
                tenant: s.tenant_id,
                namespace: s.namespace_id,
            };
            if !self.expected.contains_key(&scope) {
                continue;
            }
            for b in &s.blocks {
                for e in &b.entries {
                    let Some(p) = CounterPoint::from_entry(b, e) else {
                        continue;
                    };
                    let key = point_key(scope, &b.producer_id, e);
                    let held = self.applied.len();
                    if let Some(a) = self.applied.get_mut(&key) {
                        a.touched = a.touched.max(k);
                        // a restarted producer (higher boot_seq) starts a new series; an older sample never
                        // overwrites
                        let q = a.point;
                        let replace = if q.epoch == p.epoch {
                            p.sample_seq >= q.sample_seq
                        } else {
                            p.epoch.boot_seq >= q.epoch.boot_seq
                        };
                        if replace {
                            a.point = p;
                        }
                    } else if held < self.max_series {
                        // SEAM-18 INV-TEL-26: the hard bound holds even if pruning freed a series a queued
                        // checkpoint counted as held
                        self.applied.insert(
                            key,
                            Applied {
                                point: p,
                                touched: k,
                            },
                        );
                    }
                }
            }
        }
    }

    /// Closes interval `k`, whose collection deadline is `deadline`.
    pub fn close(&mut self, k: u64, deadline: Instant) -> Closed {
        let inbox = std::mem::take(&mut self.inbox);
        let mut on_time: Vec<Pending> = Vec::new();
        let mut late: Vec<Pending> = Vec::new();
        for p in inbox {
            if p.frame.checkpoint_seq == k && p.arrived <= deadline {
                self.release(&p);
                on_time.push(p);
            } else if p.frame.checkpoint_seq <= k {
                self.release(&p);
                late.push(p);
            } else {
                self.inbox.push(p);
            }
        }
        // SEAM-18 INV-TEL-23: a late checkpoint repairs cumulative state only; it never counts as current for k
        late.sort_by_key(|p| (p.frame.checkpoint_seq, p.arrived));
        let late_applied = u64::try_from(late.len()).unwrap_or(u64::MAX);
        for p in &late {
            self.apply(&p.frame, k);
        }
        // one checkpoint per (collector, subset): the first to arrive
        on_time.sort_by_key(|p| (p.frame.collector_id, p.frame.subset_index, p.arrived));
        on_time.dedup_by_key(|p| (p.frame.collector_id, p.frame.subset_index));
        let mut views = Vec::with_capacity(self.expected.len());
        for (scope, collectors) in &self.expected {
            // a collector idle for `idle` intervals is no longer expected, so no longer listed missing
            let expected: BTreeSet<[u8; 16]> = collectors
                .iter()
                .filter(|(_, seen)| seen.first <= k && k.saturating_sub(seen.last) < self.idle)
                .map(|(c, _)| *c)
                .collect();
            if expected.is_empty() {
                continue;
            }
            // only checkpoints whose section of this scope was admitted at intake count here: their edges are the
            // ones reserved against the per-view cap, so a section ignored at intake (no scope slot then) can never
            // push a view past it
            let admitted: Vec<&Pending> = on_time
                .iter()
                .filter(|p| p.edges.iter().any(|(s, _)| s == scope))
                .collect();
            // S3: a collector reports in this scope only if its on-time checkpoint carries a section of this scope
            let reporting: BTreeSet<[u8; 16]> =
                admitted.iter().map(|p| p.frame.collector_id).collect();
            let missing: Vec<[u8; 16]> = expected.difference(&reporting).copied().collect();
            let mut edges = Vec::new();
            for p in &admitted {
                for s in &p.frame.sections {
                    // SEAM-18 INV-TEL-09: a view is built only from its own scope's sections
                    if s.tenant_id != scope.tenant || s.namespace_id != scope.namespace {
                        continue;
                    }
                    for b in &s.blocks {
                        for e in &b.entries {
                            let Some(cur) = CounterPoint::from_entry(b, e) else {
                                continue;
                            };
                            let key = point_key(*scope, &b.producer_id, e);
                            // SEAM-18 INV-TEL-16: a reset or gap never shows as a current 1 s rate
                            let (bytes_per_s, completeness) =
                                match rate(self.applied.get(&key).map(|a| &a.point), &cur) {
                                    RateOutcome::Rate { bytes_per_s, .. } => {
                                        (Some(bytes_per_s), Completeness::Complete)
                                    }
                                    RateOutcome::GapAverage { bytes_per_s, .. } => {
                                        (Some(bytes_per_s), Completeness::GapAverage)
                                    }
                                    RateOutcome::Reset => (None, Completeness::Reset),
                                    _ => (None, Completeness::Unavailable),
                                };
                            edges.push(Edge {
                                producer: b.producer_id,
                                key: e.key,
                                bytes_per_s,
                                cumulative: cur.end,
                                completeness,
                            });
                        }
                    }
                }
            }
            let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
            views.push((
                *scope,
                View {
                    seq: k,
                    expected: count(expected.len()),
                    reporting: count(expected.len().saturating_sub(missing.len())),
                    missing,
                    edges,
                },
            ));
        }
        for p in &on_time {
            self.apply(&p.frame, k);
        }
        Closed {
            views,
            late_applied,
        }
    }
}

fn point_key(scope: Scope, producer: &[u8; 16], e: &Entry) -> PointKey {
    PointKey {
        scope,
        producer: *producer,
        key: e.key,
    }
}
