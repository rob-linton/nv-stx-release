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
//! - Values are cumulative since this process started. Every snapshot carries [`Snapshot::epoch`], a nonce drawn at
//!   start, so a reader takes a new epoch as a new series (SEAM-18 §3.18, §3.23 `rate()`), never a negative rate.
//! - Always on, independent of the billing producer (`Pipeline::metering`); billing's `metering::counts` rule is not
//!   used, so 403, 429 and 5xx answers are recorded (`denied`, `failed`).

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant};

use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};
use nv_stx_s3::op::S3OperationId;
use nv_stx_telemetry::export::prometheus::{ExportScope, Family, Sample, Value};
use nv_stx_telemetry::metric::{Histogram, HistogramSet, SeriesBudget, metrics};
use nv_stx_types::id::NamespaceId;

use super::Streamed;

/// The most namespaces whose series one lb holds.
pub(crate) const MAX_NAMESPACES: usize = 4096;
/// The interval of the WARN for requests not recorded past [`MAX_NAMESPACES`].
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

type Labels = Vec<(&'static str, String)>;

/// One namespace's series: its budget and one histogram per admitted label set.
#[derive(Debug)]
struct NsSeries {
    budget: SeriesBudget,
    series: BTreeMap<Labels, Histogram>,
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
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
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
    /// Empty, with a fresh epoch.
    pub(crate) fn new() -> Self {
        Self {
            epoch: draw_epoch(),
            namespaces: RwLock::new(HashMap::new()),
            unrecorded: AtomicU64::new(0),
            last_warn: Mutex::new(None),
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
        let mut s = lock(&slot);
        let NsSeries { budget, series } = &mut *s;
        // SEAM-18 INV-TEL-08: past the namespace budget a dimension becomes __overflow__ (counted), never dropped
        let Ok(admitted) = budget.admit(
            &metrics::S3_REQUEST_DURATION_SECONDS,
            &[("op", op_name(op)), ("outcome", outcome.label())],
        ) else {
            // the row's keys, each once, in its own scope: refused only for a caller bug (a unit test proves none)
            return;
        };
        series
            .entry(admitted.labels)
            .or_insert_with(|| Histogram::new(SET))
            .record(took.as_secs_f64());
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
        // a contended gate means another request is deciding the same WARN: never wait on it
        let Ok(mut last) = self.last_warn.try_lock() else {
            return;
        };
        let now = Instant::now();
        if last.is_none_or(|t| now.saturating_duration_since(t) >= WARN_EVERY) {
            *last = Some(now);
            drop(last);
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
                    .map(|(labels, h)| Sample {
                        scope: scope.clone(),
                        labels: labels.clone(),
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
