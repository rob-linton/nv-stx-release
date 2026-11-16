//! S4.22 task 2, slice 1a: the lb's per-namespace S3 request metric (SEAM-18 §3.11, plane P3, scope `Namespace`).
//!
//! Owner rulings (SEAM-18 owner nv-stx3, 16 November 2026; seam text owed to the docs PR):
//! - One registry row, [`metrics::S3_REQUEST_DURATION_SECONDS`] (histogram set `latency_v1`, labels `op` and
//!   `outcome`, scope `ns`, source lb). The request count is the histogram's `_count`; there is no separate count row.
//! - `op` is the S3 operation's canonical name ([`op_name`]); a request with no classified operation is `unknown`.
//! - `outcome` ([`outcome_of`]): 1xx-3xx `ok`; 401 and 403 `denied`; every other status `failed`; a streamed GET whose
//!   client ended the connection part way `cancelled`. `ambiguous` and `interrupted` are not produced here.
//! - Only a request whose namespace is known (its verified evidence's) is recorded: a namespace is never invented and
//!   there is no system-scope fallback.
//! - Bounds: per namespace one `SeriesBudget::for_namespace()` (its `__overflow__` rule); at most [`MAX_NAMESPACES`]
//!   namespaces held. A request of a further namespace is not recorded; it is counted, and one WARN per
//!   [`WARN_EVERY`] carries the count.
//! - A total of at most [`MAX_SERIES_TOTAL`] series across every namespace (review M1, XO MAJOR, 16 November 2026).
//!   A new series is admitted only while fewer are held; a held series keeps recording. A point of a refused new
//!   series is dropped and counted in one overflow counter ([`S3RequestMetrics::series_dropped`],
//!   [`Snapshot::series_dropped`]), with one WARN per [`WARN_EVERY`]. A series is keyed by its static `(op, outcome)`
//!   pair and placed in the namespace budget only when it is inserted, so a refused series holds no label bytes.
//! - Values are cumulative since this process started. Every snapshot carries [`Snapshot::epoch`], a nonce drawn at
//!   start, so a reader takes a new epoch as a new series (SEAM-18 §3.18, §3.23 `rate()`), never a negative rate.
//! - Always on, independent of the billing producer (`Pipeline::metering`); billing's `metering::counts` rule is not
//!   used, so 403, 429 and 5xx answers are recorded (`denied`, `failed`).

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant};

use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};
use nv_stx_s3::op::S3OperationId;
use nv_stx_telemetry::export::prometheus::{ExportScope, Family, Sample, Value};
use nv_stx_telemetry::metric::{Histogram, HistogramSet, OVERFLOW, SeriesBudget, metrics};
use nv_stx_types::id::NamespaceId;

use super::Streamed;

/// The most namespaces whose series one lb holds.
pub(crate) const MAX_NAMESPACES: usize = 4096;
/// The most series one lb holds across every namespace (review M1: bounds the recorder's memory, not the namespace).
pub(crate) const MAX_SERIES_TOTAL: usize = 65_536;
/// The interval of the WARN for requests not recorded past [`MAX_NAMESPACES`] or [`MAX_SERIES_TOTAL`].
pub(crate) const WARN_EVERY: Duration = Duration::from_secs(60);
/// The `op` of a request with no classified operation.
pub(crate) const UNKNOWN_OP: &str = "unknown";
/// The row's histogram set (`latency_v1`; a unit test binds it to the row).
const SET: HistogramSet = HistogramSet::LatencyV1;

/// The `outcome` label of a recorded request (the registry enum's values this slice produces).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// 1xx-3xx.
    Ok,
    /// 401, 403.
    Denied,
    /// Any other 4xx, every 5xx, and a streamed body the lb or storage stopped short.
    Failed,
    /// The client ended its connection while the streamed body was being written.
    Cancelled,
}

impl Outcome {
    /// The registry value.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Outcome::Ok => "ok",
            Outcome::Denied => "denied",
            Outcome::Failed => "failed",
            Outcome::Cancelled => "cancelled",
        }
    }
}

/// The outcome of an answer with terminal `status`. A streamed GET's status is its head's (200), so how its body ended
/// decides first: a client that went away is `cancelled`, a body the lb or storage stopped short is `failed`.
pub(crate) fn outcome_of(status: u16, streamed: Option<Streamed>) -> Outcome {
    match streamed {
        Some(Streamed::Aborted { client_gone: true }) => Outcome::Cancelled,
        Some(Streamed::Aborted { client_gone: false }) => Outcome::Failed,
        Some(Streamed::Complete) | None => match status {
            100..=399 => Outcome::Ok,
            401 | 403 => Outcome::Denied,
            _ => Outcome::Failed,
        },
    }
}

/// The `op` label: the operation's canonical name (nv-stx-s3 has no name function; this crate does not edit it), or
/// [`UNKNOWN_OP`] for an unparsed request. A variant added later is `unknown` until named here (a unit test catches it).
pub(crate) fn op_name(op: Option<S3OperationId>) -> &'static str {
    let Some(op) = op else {
        return UNKNOWN_OP;
    };
    match op {
        S3OperationId::ListBuckets => "ListBuckets",
        S3OperationId::CreateBucket => "CreateBucket",
        S3OperationId::DeleteBucket => "DeleteBucket",
        S3OperationId::HeadBucket => "HeadBucket",
        S3OperationId::GetBucketLocation => "GetBucketLocation",
        S3OperationId::GetBucketVersioning => "GetBucketVersioning",
        S3OperationId::PutBucketVersioning => "PutBucketVersioning",
        S3OperationId::PutBucketPolicy => "PutBucketPolicy",
        S3OperationId::GetBucketPolicy => "GetBucketPolicy",
        S3OperationId::DeleteBucketPolicy => "DeleteBucketPolicy",
        S3OperationId::ListObjectsV2 => "ListObjectsV2",
        S3OperationId::ListObjects => "ListObjects",
        S3OperationId::ListObjectVersions => "ListObjectVersions",
        S3OperationId::PutObject => "PutObject",
        S3OperationId::GetObject => "GetObject",
        S3OperationId::HeadObject => "HeadObject",
        S3OperationId::DeleteObject => "DeleteObject",
        S3OperationId::DeleteObjects => "DeleteObjects",
        S3OperationId::CopyObject => "CopyObject",
        S3OperationId::GetObjectTagging => "GetObjectTagging",
        S3OperationId::PutObjectTagging => "PutObjectTagging",
        S3OperationId::DeleteObjectTagging => "DeleteObjectTagging",
        S3OperationId::CreateMultipartUpload => "CreateMultipartUpload",
        S3OperationId::UploadPart => "UploadPart",
        S3OperationId::UploadPartCopy => "UploadPartCopy",
        S3OperationId::CompleteMultipartUpload => "CompleteMultipartUpload",
        S3OperationId::AbortMultipartUpload => "AbortMultipartUpload",
        S3OperationId::ListParts => "ListParts",
        S3OperationId::ListMultipartUploads => "ListMultipartUploads",
        S3OperationId::PutObjectLockConfiguration => "PutObjectLockConfiguration",
        S3OperationId::GetObjectLockConfiguration => "GetObjectLockConfiguration",
        S3OperationId::PutObjectRetention => "PutObjectRetention",
        S3OperationId::GetObjectRetention => "GetObjectRetention",
        S3OperationId::PutObjectLegalHold => "PutObjectLegalHold",
        S3OperationId::GetObjectLegalHold => "GetObjectLegalHold",
        S3OperationId::PutBucketLifecycleConfiguration => "PutBucketLifecycleConfiguration",
        S3OperationId::GetBucketLifecycleConfiguration => "GetBucketLifecycleConfiguration",
        S3OperationId::DeleteBucketLifecycle => "DeleteBucketLifecycle",
        S3OperationId::PutBucketNotificationConfiguration => "PutBucketNotificationConfiguration",
        S3OperationId::GetBucketNotificationConfiguration => "GetBucketNotificationConfiguration",
        S3OperationId::CreateTenantPrincipal => "CreateTenantPrincipal",
        S3OperationId::CreateDestinationGrant => "CreateDestinationGrant",
        S3OperationId::RevokeDestinationGrant => "RevokeDestinationGrant",
        S3OperationId::WriterLockAcquire => "WriterLockAcquire",
        S3OperationId::WriterLockHeartbeat => "WriterLockHeartbeat",
        S3OperationId::WriterLockRelease => "WriterLockRelease",
        S3OperationId::WriterLockReconcile => "WriterLockReconcile",
        S3OperationId::WriterLockBreak => "WriterLockBreak",
        S3OperationId::GetBucketLimits => "GetBucketLimits",
        S3OperationId::PutBucketLimits => "PutBucketLimits",
        S3OperationId::PutIdentityMapping => "PutIdentityMapping",
        S3OperationId::GetIdentityMapping => "GetIdentityMapping",
        S3OperationId::DeleteIdentityMapping => "DeleteIdentityMapping",
        S3OperationId::ListIdentityMappings => "ListIdentityMappings",
        S3OperationId::PutFolderSecurity => "PutFolderSecurity",
        S3OperationId::GetFolderSecurity => "GetFolderSecurity",
        S3OperationId::DeleteFolderSecurity => "DeleteFolderSecurity",
        _ => UNKNOWN_OP,
    }
}

/// A series' `(op, outcome)` labels, each a static registry value or [`OVERFLOW`].
type SeriesKey = (&'static str, &'static str);

/// One namespace's series: its budget and one histogram per admitted `(op, outcome)` pair.
#[derive(Debug)]
struct NsSeries {
    budget: SeriesBudget,
    series: BTreeMap<SeriesKey, Histogram>,
}

/// One namespace's snapshot: its families, every sample of scope `Namespace(<its canonical ID text>)`.
#[cfg_attr(
    not(test),
    allow(dead_code, reason = "S4.22 slice 1b carries the snapshot to the agent")
)]
#[derive(Clone, Debug)]
pub(crate) struct NamespaceSnapshot {
    /// The namespace.
    pub(crate) namespace: NamespaceId,
    /// Its families (one: the request duration histogram).
    pub(crate) families: Vec<Family>,
}

impl NamespaceSnapshot {
    /// The one export scope its families render in.
    #[cfg_attr(
        not(test),
        allow(dead_code, reason = "S4.22 slice 1b carries the snapshot to the agent")
    )]
    pub(crate) fn scope(&self) -> ExportScope {
        ExportScope::Namespace(self.namespace.to_text())
    }
}

/// A snapshot of every held namespace, in namespace order.
#[cfg_attr(
    not(test),
    allow(dead_code, reason = "S4.22 slice 1b carries the snapshot to the agent")
)]
#[derive(Clone, Debug)]
pub(crate) struct Snapshot {
    /// The process-start nonce: values are cumulative within one epoch; a new epoch is a new series.
    pub(crate) epoch: u64,
    /// Points dropped since start because their new series would pass the total series cap.
    pub(crate) series_dropped: u64,
    /// Per namespace.
    pub(crate) namespaces: Vec<NamespaceSnapshot>,
}

/// The lb's S3 request metric (module documentation). Shared by every connection of the listener.
#[derive(Debug)]
pub(crate) struct S3RequestMetrics {
    epoch: u64,
    namespaces: RwLock<HashMap<NamespaceId, Arc<Mutex<NsSeries>>>>,
    /// Requests not recorded because [`MAX_NAMESPACES`] namespaces are held.
    unrecorded: AtomicU64,
    /// When the last WARN for them was written.
    last_warn: Mutex<Option<Instant>>,
    /// The total series cap ([`MAX_SERIES_TOTAL`]; lower only in unit tests).
    series_cap: usize,
    /// Series held across every namespace (never above `series_cap`).
    series_held: AtomicUsize,
    /// Points dropped because their new series would pass `series_cap` (the one overflow counter).
    series_dropped: AtomicU64,
    /// When the last WARN for them was written.
    last_series_warn: Mutex<Option<Instant>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// True at most once per [`WARN_EVERY`] per `gate`. A contended gate means another request is deciding the same WARN:
/// never wait on it.
fn warn_due(gate: &Mutex<Option<Instant>>) -> bool {
    let Ok(mut last) = gate.try_lock() else {
        return false;
    };
    let now = Instant::now();
    if last.is_none_or(|t| now.saturating_duration_since(t) >= WARN_EVERY) {
        *last = Some(now);
        true
    } else {
        false
    }
}

fn read<T>(m: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    m.read().unwrap_or_else(PoisonError::into_inner)
}

fn write<T>(m: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    m.write().unwrap_or_else(PoisonError::into_inner)
}

/// The epoch nonce: 8 bytes of the OS CSPRNG, never 0 (0 is left for "no epoch").
fn draw_epoch() -> u64 {
    let mut b = [0u8; 8];
    match SystemRandom::new().fill(&mut b) {
        Ok(()) => u64::from_be_bytes(b).max(1),
        Err(_) => {
            // instrumentation never stops serving: without entropy the epoch is 0, which no drawn epoch equals
            tracing::error!(
                scope = "node",
                listener = crate::serve::LB_S3_NAME,
                "lb.s3 request metrics: no entropy for the epoch nonce; snapshots carry epoch 0"
            );
            0
        }
    }
}

impl S3RequestMetrics {
    /// Empty, with a fresh epoch and the total series cap [`MAX_SERIES_TOTAL`].
    pub(crate) fn new() -> Self {
        Self::build(MAX_SERIES_TOTAL)
    }

    /// Empty, with a total series cap of `series_cap` (unit tests: a cap small enough to reach).
    #[cfg(test)]
    pub(crate) fn with_series_cap(series_cap: usize) -> Self {
        Self::build(series_cap)
    }

    fn build(series_cap: usize) -> Self {
        Self {
            epoch: draw_epoch(),
            namespaces: RwLock::new(HashMap::new()),
            unrecorded: AtomicU64::new(0),
            last_warn: Mutex::new(None),
            series_cap,
            series_held: AtomicUsize::new(0),
            series_dropped: AtomicU64::new(0),
            last_series_warn: Mutex::new(None),
        }
    }

    // SEAM-18 INV-TEL-09: a sample is recorded only under the request's own verified namespace; none, nothing recorded
    /// Records one answered request of `namespace` (`None`: not recorded) that took `took`.
    pub(crate) fn record(
        &self,
        namespace: Option<NamespaceId>,
        op: Option<S3OperationId>,
        outcome: Outcome,
        took: Duration,
    ) {
        let Some(ns) = namespace else {
            return;
        };
        let Some(slot) = self.slot(ns) else {
            self.unrecorded_one();
            return;
        };
        let secs = took.as_secs_f64();
        let key: SeriesKey = (op_name(op), outcome.label());
        let mut s = lock(&slot);
        let NsSeries { budget, series } = &mut *s;
        // a held series keeps recording, whatever the total
        if let Some(h) = series.get_mut(&key) {
            h.record(secs);
            return;
        }
        // review M1: a new series takes a slot of the total first; refused, it is counted and enters no budget
        if !self.reserve_series() {
            self.series_dropped_one();
            return;
        }
        // SEAM-18 INV-TEL-08: past the namespace budget a dimension becomes __overflow__ (counted), never dropped
        let Ok(admitted) = budget.admit(
            &metrics::S3_REQUEST_DURATION_SECONDS,
            &[("op", key.0), ("outcome", key.1)],
        ) else {
            // the row's keys, each once, in its own scope: refused only for a caller bug (a unit test proves none)
            self.release_series();
            return;
        };
        let key = if admitted.overflowed {
            // the budget's overflow series (a unit test proves no producible pair reaches it)
            let pick = |k: &str, mine: &'static str| -> &'static str {
                match admitted.labels.iter().find(|(l, _)| *l == k) {
                    Some((_, v)) if v == OVERFLOW => OVERFLOW,
                    _ => mine,
                }
            };
            (pick("op", key.0), pick("outcome", key.1))
        } else {
            key
        };
        match series.entry(key) {
            Entry::Occupied(mut e) => {
                // an existing overflow series took the point: the reserved slot is not used
                self.release_series();
                e.get_mut().record(secs);
            }
            Entry::Vacant(e) => e.insert(Histogram::new(SET)).record(secs),
        }
    }

    /// Takes one slot of the total series cap; `false` when `series_cap` series are held. A compare-exchange, so
    /// concurrent new series never pass the cap.
    fn reserve_series(&self) -> bool {
        self.series_held
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (n < self.series_cap).then_some(n.saturating_add(1))
            })
            .is_ok()
    }

    /// Returns a slot [`Self::reserve_series`] took and no series used.
    fn release_series(&self) {
        // only after a successful reserve, so never below 0
        let _ = self
            .series_held
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                Some(n.saturating_sub(1))
            });
    }

    /// Counts one point dropped at the total series cap, and writes the WARN at most once per [`WARN_EVERY`].
    fn series_dropped_one(&self) {
        let total = self
            .series_dropped
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        if warn_due(&self.last_series_warn) {
            tracing::warn!(
                scope = "node",
                listener = crate::serve::LB_S3_NAME,
                series_cap = self.series_cap,
                series_dropped_total = total,
                "lb.s3 request metrics: the total series cap is reached; points of new series are not recorded"
            );
        }
    }

    /// Points dropped since start because their new series would pass the total series cap.
    #[cfg_attr(
        not(test),
        allow(dead_code, reason = "S4.22 slice 1b carries the snapshot to the agent")
    )]
    pub(crate) fn series_dropped(&self) -> u64 {
        self.series_dropped.load(Ordering::Relaxed)
    }

    /// `ns`'s series, created when fewer than [`MAX_NAMESPACES`] are held; `None` past the limit.
    fn slot(&self, ns: NamespaceId) -> Option<Arc<Mutex<NsSeries>>> {
        {
            let held = read(&self.namespaces);
            if let Some(s) = held.get(&ns) {
                return Some(Arc::clone(s));
            }
            if held.len() >= MAX_NAMESPACES {
                return None;
            }
        }
        let mut held = write(&self.namespaces);
        if let Some(s) = held.get(&ns) {
            return Some(Arc::clone(s));
        }
        if held.len() >= MAX_NAMESPACES {
            return None;
        }
        let s = Arc::new(Mutex::new(NsSeries {
            budget: SeriesBudget::for_namespace(),
            series: BTreeMap::new(),
        }));
        held.insert(ns, Arc::clone(&s));
        Some(s)
    }

    /// Counts one request not recorded past [`MAX_NAMESPACES`], and writes the WARN at most once per [`WARN_EVERY`].
    fn unrecorded_one(&self) {
        let total = self
            .unrecorded
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        if warn_due(&self.last_warn) {
            tracing::warn!(
                scope = "node",
                listener = crate::serve::LB_S3_NAME,
                namespaces_held = MAX_NAMESPACES,
                unrecorded_total = total,
                "lb.s3 request metrics: the namespace limit is reached; requests of further namespaces are not recorded"
            );
        }
    }

    /// Requests not recorded past [`MAX_NAMESPACES`] since start.
    #[cfg(test)]
    pub(crate) fn unrecorded(&self) -> u64 {
        self.unrecorded.load(Ordering::Relaxed)
    }

    /// Every held namespace's families, with the epoch.
    #[cfg_attr(
        not(test),
        allow(dead_code, reason = "S4.22 slice 1b carries the snapshot to the agent")
    )]
    pub(crate) fn snapshot(&self) -> Snapshot {
        let held: Vec<(NamespaceId, Arc<Mutex<NsSeries>>)> = read(&self.namespaces)
            .iter()
            .map(|(ns, s)| (*ns, Arc::clone(s)))
            .collect();
        let mut namespaces: Vec<NamespaceSnapshot> = held
            .into_iter()
            .map(|(namespace, s)| {
                let scope = ExportScope::Namespace(namespace.to_text());
                let samples = lock(&s)
                    .series
                    .iter()
                    .map(|(&(op, outcome), h)| Sample {
                        scope: scope.clone(),
                        // the row's label order (op, outcome); a unit test binds it to the row
                        labels: vec![("op", op.to_owned()), ("outcome", outcome.to_owned())],
                        value: Value::Histogram {
                            buckets: h.counts().to_vec(),
                            sum: h.sum(),
                        },
                    })
                    .collect();
                NamespaceSnapshot {
                    namespace,
                    families: vec![Family {
                        desc: &metrics::S3_REQUEST_DURATION_SECONDS,
                        samples,
                    }],
                }
            })
            .collect();
        namespaces.sort_by_key(|n| n.namespace);
        Snapshot {
            epoch: self.epoch,
            series_dropped: self.series_dropped(),
            namespaces,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nv_stx_telemetry::export::prometheus::{RenderError, render};
    use nv_stx_telemetry::metric::ScopeClass;

    fn ns(i: u32) -> NamespaceId {
        let mut b = [0x40u8; 16];
        b[..4].copy_from_slice(&i.to_be_bytes());
        NamespaceId::from_bytes(b).unwrap()
    }

    /// (count, sum) of `ns`'s sample with `op`/`outcome`, if any.
    fn sample(s: &Snapshot, ns: NamespaceId, op: &str, outcome: &str) -> Option<(u64, f64)> {
        let n = s.namespaces.iter().find(|n| n.namespace == ns)?;
        n.families[0].samples.iter().find_map(|x| {
            let want = vec![("op", op.to_owned()), ("outcome", outcome.to_owned())];
            match &x.value {
                Value::Histogram { buckets, sum } if x.labels == want => {
                    Some((buckets.iter().sum(), *sum))
                }
                _ => None,
            }
        })
    }

    /// The status table of the owner ruling, and a streamed body's end deciding before the head's 200.
    #[test]
    fn status_to_outcome_table() {
        for (status, want) in [
            (100, Outcome::Ok),
            (200, Outcome::Ok),
            (204, Outcome::Ok),
            (206, Outcome::Ok),
            (304, Outcome::Ok),
            (399, Outcome::Ok),
            (400, Outcome::Failed),
            (401, Outcome::Denied),
            (403, Outcome::Denied),
            (404, Outcome::Failed),
            (409, Outcome::Failed),
            (412, Outcome::Failed),
            (421, Outcome::Failed),
            (429, Outcome::Failed),
            (499, Outcome::Failed),
            (500, Outcome::Failed),
            (501, Outcome::Failed),
            (503, Outcome::Failed),
            (599, Outcome::Failed),
        ] {
            assert_eq!(outcome_of(status, None), want, "{status}");
            assert_eq!(
                outcome_of(status, Some(Streamed::Complete)),
                want,
                "{status}"
            );
        }
        assert_eq!(
            outcome_of(200, Some(Streamed::Aborted { client_gone: true })),
            Outcome::Cancelled
        );
        assert_eq!(
            outcome_of(200, Some(Streamed::Aborted { client_gone: false })),
            Outcome::Failed
        );
        // every produced value is in the registry row's `outcome` enum
        let row = metrics::S3_REQUEST_DURATION_SECONDS
            .label("outcome")
            .unwrap();
        for o in [
            Outcome::Ok,
            Outcome::Denied,
            Outcome::Failed,
            Outcome::Cancelled,
        ] {
            assert!(row.admits(o.label()), "{o:?}");
        }
    }

    /// Every operation nv-stx-s3 classifies has its own name (its variant's, the canonical one), none is `unknown`,
    /// and with `unknown` they fit the row's `op` bound of 64.
    #[test]
    fn every_operation_has_its_canonical_name_and_none_is_unknown() {
        let ops: Vec<S3OperationId> = (0..=u64::from(u16::MAX))
            .filter_map(S3OperationId::from_code)
            .collect();
        assert!(ops.len() >= 57, "harness: the classified operations");
        let mut names = std::collections::BTreeSet::new();
        for op in &ops {
            let name = op_name(Some(*op));
            assert_ne!(name, UNKNOWN_OP, "{op:?} is unnamed");
            assert_eq!(name, format!("{op:?}"), "the canonical name");
            assert!(names.insert(name), "{name} twice");
        }
        assert_eq!(op_name(None), UNKNOWN_OP);
        assert!(!names.contains(UNKNOWN_OP));
        assert!(names.len() < 64, "{} names and `unknown`", names.len());
    }

    /// The row this module records: a namespace-only histogram over `latency_v1`, whose buckets the snapshot's match.
    #[test]
    fn the_row_is_a_namespace_histogram_over_latency_v1() {
        let d = &metrics::S3_REQUEST_DURATION_SECONDS;
        assert_eq!(d.histogram_set, Some(SET.name()));
        assert_eq!(d.buckets.len(), SET.buckets());
        assert_eq!(d.scopes, &[ScopeClass::Namespace]);
        // the snapshot writes a series' labels in this order
        assert_eq!(
            d.labels.iter().map(|l| l.key).collect::<Vec<_>>(),
            ["op", "outcome"]
        );
        // every (op, outcome) this module can produce is admitted unchanged, never refused or overflowed
        let mut b = SeriesBudget::for_namespace();
        let ops = (0..=u64::from(u16::MAX))
            .filter_map(S3OperationId::from_code)
            .map(Some)
            .chain([None]);
        for op in ops {
            for o in [
                Outcome::Ok,
                Outcome::Denied,
                Outcome::Failed,
                Outcome::Cancelled,
            ] {
                let a = b
                    .admit(d, &[("op", op_name(op)), ("outcome", o.label())])
                    .unwrap();
                assert!(!a.overflowed, "{op:?} {o:?}");
            }
        }
    }

    /// No namespace: nothing recorded. A recorded request lands in its own namespace only, with its duration.
    #[test]
    fn a_request_without_a_namespace_is_not_recorded() {
        let m = S3RequestMetrics::new();
        m.record(
            None,
            Some(S3OperationId::GetObject),
            Outcome::Ok,
            Duration::from_millis(3),
        );
        assert!(m.snapshot().namespaces.is_empty());
        m.record(Some(ns(1)), None, Outcome::Failed, Duration::from_millis(3));
        let s = m.snapshot();
        assert_eq!(s.namespaces.len(), 1);
        let (count, sum) = sample(&s, ns(1), UNKNOWN_OP, "failed").unwrap();
        assert_eq!(count, 1);
        assert!((sum - 0.003).abs() < 1e-9, "{sum}");
        assert_eq!(m.unrecorded(), 0);
    }

    /// The namespace cap: the 4097th namespace is not recorded (and counted), the held ones still are.
    #[test]
    fn the_namespace_past_the_cap_is_not_recorded() {
        let m = S3RequestMetrics::new();
        let cap = u32::try_from(MAX_NAMESPACES).unwrap();
        for i in 0..cap {
            m.record(
                Some(ns(i)),
                Some(S3OperationId::HeadBucket),
                Outcome::Ok,
                Duration::from_micros(50),
            );
        }
        assert_eq!(m.snapshot().namespaces.len(), MAX_NAMESPACES);
        // DENY: the 4097th
        m.record(
            Some(ns(cap)),
            Some(S3OperationId::HeadBucket),
            Outcome::Ok,
            Duration::from_micros(50),
        );
        m.record(
            Some(ns(cap)),
            Some(S3OperationId::GetObject),
            Outcome::Ok,
            Duration::from_micros(50),
        );
        let s = m.snapshot();
        assert_eq!(s.namespaces.len(), MAX_NAMESPACES);
        assert!(s.namespaces.iter().all(|n| n.namespace != ns(cap)));
        assert_eq!(m.unrecorded(), 2);
        // PRESERVE: a held namespace keeps recording past the cap
        m.record(
            Some(ns(0)),
            Some(S3OperationId::HeadBucket),
            Outcome::Ok,
            Duration::from_micros(50),
        );
        assert_eq!(
            sample(&m.snapshot(), ns(0), "HeadBucket", "ok").map(|x| x.0),
            Some(2)
        );
        assert_eq!(m.unrecorded(), 2);
    }

    /// Series held across every namespace of `s`.
    fn series_in(s: &Snapshot) -> usize {
        s.namespaces
            .iter()
            .map(|n| n.families[0].samples.len())
            .sum()
    }

    /// Series placed in the namespace budgets of `m` (a refused series must place none).
    fn budgeted(m: &S3RequestMetrics) -> usize {
        read(&m.namespaces)
            .values()
            .map(|s| lock(s).budget.active_series())
            .sum()
    }

    /// Review M1: past the total series cap a new series is dropped and counted in the one overflow counter, across
    /// namespaces; a held series keeps recording; a refused series holds no budget entry. Production's cap is 65 536.
    #[test]
    fn the_total_series_cap_drops_new_series_and_counts_them() {
        assert_eq!(S3RequestMetrics::new().series_cap, MAX_SERIES_TOTAL);
        assert_eq!(MAX_SERIES_TOTAL, 65_536);
        const CAP: usize = 10;
        let m = S3RequestMetrics::with_series_cap(CAP);
        let ops = [
            S3OperationId::GetObject,
            S3OperationId::PutObject,
            S3OperationId::HeadObject,
            S3OperationId::DeleteObject,
            S3OperationId::ListObjectsV2,
        ];
        // 3 namespaces x 5 ops: 15 distinct series, each once
        for i in 0..3 {
            for op in ops {
                m.record(Some(ns(i)), Some(op), Outcome::Ok, Duration::from_millis(1));
            }
        }
        let s = m.snapshot();
        assert_eq!(series_in(&s), CAP, "exactly the cap held");
        assert_eq!(m.series_dropped(), 5, "every refused point counted");
        assert_eq!(s.series_dropped, 5, "the snapshot carries the counter");
        assert_eq!(budgeted(&m), CAP, "a refused series enters no budget");
        assert_eq!(m.unrecorded(), 0, "the namespace limit is not involved");
        // DENY: a refused series stays refused, each point counted; a new outcome of a held op is a new series
        m.record(
            Some(ns(2)),
            Some(S3OperationId::ListObjectsV2),
            Outcome::Ok,
            Duration::from_millis(1),
        );
        m.record(
            Some(ns(0)),
            Some(S3OperationId::GetObject),
            Outcome::Failed,
            Duration::from_millis(1),
        );
        assert_eq!(m.series_dropped(), 7);
        assert_eq!(sample(&m.snapshot(), ns(2), "ListObjectsV2", "ok"), None);
        assert_eq!(sample(&m.snapshot(), ns(0), "GetObject", "failed"), None);
        // PRESERVE: a held series keeps recording after the cap is reached
        m.record(
            Some(ns(0)),
            Some(S3OperationId::GetObject),
            Outcome::Ok,
            Duration::from_millis(1),
        );
        let s = m.snapshot();
        assert_eq!(sample(&s, ns(0), "GetObject", "ok").map(|x| x.0), Some(2));
        assert_eq!(series_in(&s), CAP);
        assert_eq!(s.series_dropped, 7);
        assert_eq!(budgeted(&m), CAP);
    }

    /// Review M1: concurrent new series never pass the total cap; every point past it is counted.
    #[test]
    fn concurrent_new_series_never_pass_the_total_cap() {
        const CAP: usize = 64;
        let m = S3RequestMetrics::with_series_cap(CAP);
        let ops: Vec<S3OperationId> = (0..=u64::from(u16::MAX))
            .filter_map(S3OperationId::from_code)
            .collect();
        let outcomes = [
            Outcome::Ok,
            Outcome::Denied,
            Outcome::Failed,
            Outcome::Cancelled,
        ];
        const THREADS: u32 = 8;
        std::thread::scope(|sc| {
            for t in 0..THREADS {
                let (m, ops) = (&m, &ops);
                sc.spawn(move || {
                    for op in ops {
                        for o in outcomes {
                            m.record(Some(ns(t)), Some(*op), o, Duration::from_micros(1));
                        }
                    }
                });
            }
        });
        let distinct = ops.len() * outcomes.len() * THREADS as usize;
        assert!(distinct > CAP, "harness: more distinct series than the cap");
        let s = m.snapshot();
        assert_eq!(series_in(&s), CAP);
        assert_eq!(m.series_held.load(Ordering::Relaxed), CAP);
        assert_eq!(m.series_dropped(), (distinct - CAP) as u64);
        assert_eq!(budgeted(&m), CAP);
    }

    /// Each snapshot renders in its own namespace's scope only; another namespace's family is refused there. Two
    /// processes (two starts) have different epochs; one process keeps its epoch.
    #[test]
    fn a_namespace_snapshot_renders_only_in_its_scope_and_carries_the_epoch() {
        let m = S3RequestMetrics::new();
        m.record(
            Some(ns(1)),
            Some(S3OperationId::GetObject),
            Outcome::Ok,
            Duration::from_millis(2),
        );
        m.record(
            Some(ns(2)),
            Some(S3OperationId::PutObject),
            Outcome::Denied,
            Duration::from_millis(2),
        );
        let s = m.snapshot();
        let (a, b) = (&s.namespaces[0], &s.namespaces[1]);
        let text = render(&a.scope(), &a.families).unwrap();
        assert!(
            text.contains(
                "nvstx_s3_request_duration_seconds_count{op=\"GetObject\",outcome=\"ok\"} 1\n"
            ),
            "{text}"
        );
        assert!(!text.contains("PutObject"), "{text}");
        assert_eq!(
            render(&a.scope(), &b.families),
            Err(RenderError::ForeignScope {
                metric: metrics::S3_REQUEST_DURATION_SECONDS.name
            })
        );
        assert_eq!(
            render(&ExportScope::System, &a.families),
            Err(RenderError::ScopeNotExported {
                metric: metrics::S3_REQUEST_DURATION_SECONDS.name
            })
        );
        assert_ne!(s.epoch, 0);
        assert_eq!(m.snapshot().epoch, s.epoch);
        assert_ne!(S3RequestMetrics::new().epoch, s.epoch);
    }
}
