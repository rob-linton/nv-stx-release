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
}

/// The identity of one cumulative counter, per scope (SEAM-18 INV-TEL-09: scopes never share a series).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct PointKey {
    scope: Scope,
    producer: [u8; 16],
    key: CounterKey,
}

/// The interval closer: pending checkpoints, the cumulative state they built, and the collectors expected per scope.
#[derive(Debug, Default)]
pub struct Closer {
    inbox: Vec<Pending>,
    applied: HashMap<PointKey, CounterPoint>,
    /// Per scope, each collector and the first interval it is expected for.
    expected: BTreeMap<Scope, BTreeMap<[u8; 16], u64>>,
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
    /// Checkpoints waiting.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.inbox.len()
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

    /// Queues an accepted checkpoint and records its collector as expected in `scopes` from its interval on.
    pub fn queue(&mut self, frame: NvtcFrame, arrived: Instant, scopes: &[Scope]) {
        for s in scopes {
            let first = self
                .expected
                .entry(*s)
                .or_default()
                .entry(frame.collector_id)
                .or_insert(frame.checkpoint_seq);
            *first = (*first).min(frame.checkpoint_seq);
        }
        self.inbox.push(Pending { arrived, frame });
    }

    fn apply(&mut self, frame: &NvtcFrame) {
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
                    // a restarted producer (higher boot_seq) starts a new series; an older sample never overwrites
                    let replace = self.applied.get(&key).is_none_or(|q| {
                        if q.epoch == p.epoch {
                            p.sample_seq >= q.sample_seq
                        } else {
                            p.epoch.boot_seq >= q.epoch.boot_seq
                        }
                    });
                    if replace {
                        self.applied.insert(key, p);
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
                on_time.push(p);
            } else if p.frame.checkpoint_seq <= k {
                late.push(p);
            } else {
                self.inbox.push(p);
            }
        }
        // SEAM-18 INV-TEL-23: a late checkpoint repairs cumulative state only; it never counts as current for k
        late.sort_by_key(|p| (p.frame.checkpoint_seq, p.arrived));
        let late_applied = u64::try_from(late.len()).unwrap_or(u64::MAX);
        for p in &late {
            self.apply(&p.frame);
        }
        // one checkpoint per (collector, subset): the first to arrive
        on_time.sort_by_key(|p| (p.frame.collector_id, p.frame.subset_index, p.arrived));
        on_time.dedup_by_key(|p| (p.frame.collector_id, p.frame.subset_index));
        let reporting: BTreeSet<[u8; 16]> = on_time.iter().map(|p| p.frame.collector_id).collect();

        let mut views = Vec::with_capacity(self.expected.len());
        for (scope, collectors) in &self.expected {
            let expected: BTreeSet<[u8; 16]> = collectors
                .iter()
                .filter(|(_, first)| **first <= k)
                .map(|(c, _)| *c)
                .collect();
            if expected.is_empty() {
                continue;
            }
            let missing: Vec<[u8; 16]> = expected.difference(&reporting).copied().collect();
            let mut edges = Vec::new();
            for p in &on_time {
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
                                match rate(self.applied.get(&key), &cur) {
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
            self.apply(&p.frame);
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
