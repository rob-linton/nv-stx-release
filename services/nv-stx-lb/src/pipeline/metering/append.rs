//! S4.20 slice 1: the lb's appender. With `metering.append` on (a product key, default off; XO ruling, 16 November
//! 2026), a sealed checkpoint is no longer discarded (owner ruling B1) but appended through C2 `AppendMeterCheckpoint`
//! (method 7; SEAM-03 §3.16, SEAM-08 OD-RPC-19 (a), SEAM-25 §3.9 rules 1-3, ruling Q7):
//!
//! - a cut kicks one [`LbMetering::flush`] on the runtime after releasing the cut lock, at most one at a time;
//! - a flush sends each namespace's unacknowledged checkpoints oldest first, as their sealed bytes:
//!   - `Committed` or `Duplicate` (a resend after a lost answer): `acknowledge` (SEAM-25 INV-BIL-31: only after the
//!     CP-019 commit returned);
//!   - `BIL_EVIDENCE_REJECTED`: the checkpoint is discarded with an ERROR line naming the namespace, seq and code; a
//!     resend of the same bytes can never succeed;
//!   - a request over one frame (OD-RPC-19 (a)): kept, with an ERROR line, never split; the namespace stops there;
//!   - any other failure: the namespace stops there, its checkpoint kept byte for byte for the next cut;
//! - the orderly end (`serve::close`) awaits one more flush after the drain, bounded by [`FINAL_FLUSH_TIMEOUT`], so the
//!   `final` checkpoints go out.
//!
//! The namespace stops at the first checkpoint it cannot send, so a later seq never reaches intake before an earlier one
//! (SEAM-25 §3.11: a `seq` at or below the last applied is a duplicate there). Owner ruling B3 is kept: a namespace in
//! `StopBillable` is never refused a request in slice 1.

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use nv_stx_billing::producer::{SealedCheckpoint, pack_epoch};
use nv_stx_errors::{Deadline, ErrorCode, bil};
use nv_stx_metadata::lb_adapter::{AppendMeterCheckpoint, AppendMeterCheckpointResult};
use nv_stx_types::id::NamespaceId;

use super::{LbMetering, lock};

/// How long the orderly end waits for the flush of the `final` checkpoints.
pub(crate) const FINAL_FLUSH_TIMEOUT: Duration = Duration::from_secs(5);

/// The budget of one append (the envelope's `budget_ms` is what is left of it after the hop reserve).
pub(crate) const APPEND_BUDGET: Duration = Duration::from_secs(10);

/// Why one append failed, as the flush acts on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AppendError {
    /// CP-019 refused the checkpoint as evidence (`BIL_EVIDENCE_REJECTED`): it never succeeds on resend.
    Rejected(ErrorCode),
    /// The request exceeds one frame (OD-RPC-19 (a)): never sent, never split.
    OverFrame,
    /// Anything else (no envelope scope, a lost session, a timeout, another code): kept for the next cut.
    Failed {
        /// A stable class name for the log.
        class: &'static str,
        /// The peer's code, when it answered one.
        code: Option<ErrorCode>,
    },
}

/// One append's future.
pub(crate) type AppendFuture<'a> =
    Pin<Box<dyn Future<Output = Result<AppendMeterCheckpointResult, AppendError>> + Send + 'a>>;

/// Where checkpoints are appended: the C2 client in the lb ([`MetaSink`]), a scripted double in tests.
pub(crate) trait MeterSink: Send + Sync {
    /// Appends `req` once.
    fn append<'a>(&'a self, req: &'a AppendMeterCheckpoint) -> AppendFuture<'a>;
}

/// The lb's sink: C2 method 7 over the META sessions, the envelope scope from the endpoint directory.
#[cfg(feature = "provider-cp-021")]
pub(crate) struct MetaSink {
    /// The META client (shared places with the pipeline's).
    pub(crate) meta: crate::meta::MetaClient,
    /// The endpoint directory, for each namespace's advisory envelope scope (SEAM-08 §3.28, 0.11).
    pub(crate) endpoints: super::super::EndpointDirectory,
    /// The configuration generation of the envelopes.
    pub(crate) config_generation: core::num::NonZeroU64,
}

#[cfg(feature = "provider-cp-021")]
impl MeterSink for MetaSink {
    fn append<'a>(&'a self, req: &'a AppendMeterCheckpoint) -> AppendFuture<'a> {
        Box::pin(async move {
            use crate::meta::{METER_OVER_FRAME, MetaError, MetaHeader};
            use crate::serve::respond::Entropy;
            use nv_stx_kernel::ids;
            use nv_stx_types::id::RequestKind;
            // SEAM-08 INV-RPC-01: the stream binds the checkpoint's namespace, scoped by its endpoint binding
            let Some(scope) = self.endpoints.scope_of_namespace(req.namespace) else {
                return Err(AppendError::Failed {
                    class: "no-endpoint-scope",
                    code: None,
                });
            };
            // a request ID of its own, minted by the lb kernel (as a COPY's source read is, pipeline/copy.rs)
            let request_id =
                ids::mint::<ids::Lb, RequestKind>(&mut Entropy::new()).map_err(|_| {
                    AppendError::Failed {
                        class: "request-id",
                        code: None,
                    }
                })?;
            let flags = nv_stx_telemetry::TraceFlags::default();
            let h = MetaHeader {
                request_id,
                scope,
                deadline: Deadline::after(Instant::now(), APPEND_BUDGET),
                trace: super::super::root_trace(&request_id, flags),
                config_generation: self.config_generation,
            };
            self.meta
                .append_meter_checkpoint(&h, req)
                .await
                .map_err(|e| match e {
                    MetaError::Refused { rule, .. } if rule == METER_OVER_FRAME => {
                        AppendError::OverFrame
                    }
                    MetaError::Peer { error, .. } if error.code == bil::BIL_EVIDENCE_REJECTED => {
                        AppendError::Rejected(error.code)
                    }
                    MetaError::Peer { error, .. } => AppendError::Failed {
                        class: "peer",
                        code: Some(error.code),
                    },
                    other => AppendError::Failed {
                        class: other.class(),
                        code: None,
                    },
                })
        })
    }
}

/// The appender attached to a producer ([`LbMetering::attach`]).
pub(crate) struct Appender {
    sink: Arc<dyn MeterSink>,
    handle: tokio::runtime::Handle,
    /// The producer, for the flush a cut kicks (no cycle: the producer owns the appender).
    me: Weak<LbMetering>,
    /// One flush at a time; [`LbMetering::flush`] waits for a running one.
    flush: tokio::sync::Mutex<()>,
    /// A kicked flush is queued or running: a cut meanwhile kicks no second one.
    kicked: Arc<AtomicBool>,
    /// Every namespace a checkpoint was sealed for in this epoch.
    namespaces: Mutex<BTreeSet<NamespaceId>>,
    /// A cut kicks a flush (always, outside the tests that drive [`LbMetering::flush`] themselves).
    auto: bool,
    /// (S4.21 5b-2b) The run of consecutive `BIL_EVIDENCE_REJECTED` answers ([`LbMetering::refused_long`]).
    refusals: Mutex<Refusals>,
}

/// (S4.21 5b-2b) A run of consecutive `BIL_EVIDENCE_REJECTED` answers to this producer's appends; any accepted append
/// (`Committed` or `Duplicate`) ends it.
#[derive(Clone, Copy, Debug, Default)]
struct Refusals {
    /// How many in a row.
    count: u32,
    /// When the first and the latest of them came.
    first: Option<tokio::time::Instant>,
    last: Option<tokio::time::Instant>,
}

impl core::fmt::Debug for Appender {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Appender").finish_non_exhaustive()
    }
}

/// What one flush did, for the orderly end's log and the tests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Flushed {
    /// Acknowledged after `Committed`.
    pub(crate) committed: u32,
    /// Acknowledged after `Duplicate`.
    pub(crate) duplicate: u32,
    /// Discarded after `BIL_EVIDENCE_REJECTED`.
    pub(crate) rejected: u32,
    /// Namespaces stopped with their checkpoints kept.
    pub(crate) kept: u32,
}

impl Appender {
    /// Notes the namespaces of `sealed`, which the next flush sends.
    pub(super) fn note(&self, sealed: &[SealedCheckpoint]) {
        let mut n = lock(&self.namespaces);
        for s in sealed {
            n.insert(s.namespace);
        }
    }

    /// Kicks one flush on the runtime, unless one is already queued or running.
    pub(super) fn kick(&self) {
        if !self.auto || self.kicked.swap(true, Ordering::AcqRel) {
            return;
        }
        let (me, kicked) = (self.me.clone(), Arc::clone(&self.kicked));
        self.handle.spawn(async move {
            if let Some(m) = me.upgrade() {
                // cleared before the flush takes the checkpoints, so a cut meanwhile kicks the next one
                kicked.store(false, Ordering::Release);
                m.flush().await;
            } else {
                kicked.store(false, Ordering::Release);
            }
        });
    }
}

impl LbMetering {
    /// Attaches the appender: from here on a cut keeps its checkpoints and kicks a flush to `sink` on `handle`, instead
    /// of discarding them (B1). Once only; a second attach is refused (`false`).
    pub(crate) fn attach(
        self: &Arc<Self>,
        sink: Arc<dyn MeterSink>,
        handle: tokio::runtime::Handle,
    ) -> bool {
        self.attach_with(sink, handle, true)
    }

    /// [`LbMetering::attach`] whose cuts kick no flush: the test drives each flush itself, so its outcome is
    /// deterministic.
    #[cfg(test)]
    pub(crate) fn attach_manual(
        self: &Arc<Self>,
        sink: Arc<dyn MeterSink>,
        handle: tokio::runtime::Handle,
    ) -> bool {
        self.attach_with(sink, handle, false)
    }

    fn attach_with(
        self: &Arc<Self>,
        sink: Arc<dyn MeterSink>,
        handle: tokio::runtime::Handle,
        auto: bool,
    ) -> bool {
        let a = Appender {
            auto,
            sink,
            handle,
            me: Arc::downgrade(self),
            flush: tokio::sync::Mutex::new(()),
            kicked: Arc::new(AtomicBool::new(false)),
            namespaces: Mutex::new(BTreeSet::new()),
            refusals: Mutex::new(Refusals::default()),
        };
        let attached = self.appender.set(a).is_ok();
        if attached {
            tracing::info!(
                scope = "node",
                producer_kind = "LbRelay",
                producer_index = self.set.producer().index,
                "lb metering: metering.append is on; sealed checkpoints are appended through AppendMeterCheckpoint"
            );
        }
        attached
    }

    /// Whether an appender is attached (`metering.append` on).
    pub(crate) fn appends(&self) -> bool {
        self.appender.get().is_some()
    }

    /// (S4.21 5b-2b, the 5b-2a review's MED) Whether this producer's appends have been refused `BIL_EVIDENCE_REJECTED`
    /// for longer than CP-019's record-cache window: at least `count` in a row, the first and the latest at least
    /// `span` apart, and no accepted append since ([`super::own::Timing`]). Without an appender, never.
    #[cfg_attr(
        feature = "bed-file-identity",
        allow(
            dead_code,
            reason = "a bed build installs its configured producer; only its tests ask"
        )
    )]
    pub(crate) fn refused_long(&self, count: u32, span: Duration) -> bool {
        self.appender.get().is_some_and(|a| {
            let r = *lock(&a.refusals);
            match (r.first, r.last) {
                (Some(first), Some(last)) => {
                    r.count >= count && last.saturating_duration_since(first) >= span
                }
                _ => false,
            }
        })
    }

    /// Sends every unacknowledged checkpoint, namespace by namespace, oldest first (module documentation). Without an
    /// appender, nothing.
    pub(crate) async fn flush(&self) -> Flushed {
        let mut out = Flushed::default();
        let Some(a) = self.appender.get() else {
            return out;
        };
        let _one = a.flush.lock().await;
        let namespaces: Vec<NamespaceId> = lock(&a.namespaces).iter().copied().collect();
        let p = self.set.producer();
        for ns in namespaces {
            for c in self.set.unappended(ns) {
                // SEAM-25 INV-BIL-31: a resend carries the sealed bytes unchanged
                let req = AppendMeterCheckpoint {
                    namespace: ns,
                    producer_id: p.id,
                    producer_kind: p.kind.code(),
                    producer_index: p.index,
                    boot_epoch: pack_epoch(p.epoch),
                    seq: c.seq,
                    parts: c.parts.clone(),
                };
                match a.sink.append(&req).await {
                    Ok(r) => {
                        // SEAM-25 INV-BIL-31: acknowledged only after the CP-019 commit returned
                        self.set.acknowledge(ns, c.seq);
                        *lock(&a.refusals) = Refusals::default();
                        let (answer, order) = match r {
                            AppendMeterCheckpointResult::Committed { commit_order } => {
                                out.committed = out.committed.saturating_add(1);
                                ("committed", commit_order)
                            }
                            AppendMeterCheckpointResult::Duplicate { commit_order } => {
                                out.duplicate = out.duplicate.saturating_add(1);
                                ("duplicate", commit_order)
                            }
                        };
                        tracing::info!(
                            scope = "namespace",
                            ns = %ns,
                            producer_kind = "LbRelay",
                            seq = c.seq,
                            is_final = c.r#final,
                            answer,
                            commit_order = order,
                            "lb metering: checkpoint appended"
                        );
                    }
                    Err(AppendError::Rejected(code)) => {
                        // SEAM-25 INV-BIL-30: refused as evidence, it never succeeds on resend: discarded, and loud
                        self.set.discard_unappended(ns, c.seq);
                        out.rejected = out.rejected.saturating_add(1);
                        {
                            let now = tokio::time::Instant::now();
                            let mut r = lock(&a.refusals);
                            r.count = r.count.saturating_add(1);
                            r.first.get_or_insert(now);
                            r.last = Some(now);
                        }
                        tracing::error!(
                            scope = "namespace",
                            ns = %ns,
                            producer_kind = "LbRelay",
                            seq = c.seq,
                            err.code = code.name().unwrap_or("unknown"),
                            "lb metering: a checkpoint was rejected as evidence and is discarded"
                        );
                    }
                    Err(AppendError::OverFrame) => {
                        // SEAM-08 OD-RPC-19: (a) one frame, never split; kept, and the namespace stops here
                        out.kept = out.kept.saturating_add(1);
                        tracing::error!(
                            scope = "namespace",
                            ns = %ns,
                            producer_kind = "LbRelay",
                            seq = c.seq,
                            parts = c.parts.len(),
                            bytes = c.byte_len(),
                            "lb metering: a checkpoint exceeds one frame (OD-RPC-19 (a)); it is kept unsent"
                        );
                        break;
                    }
                    Err(AppendError::Failed { class, code }) => {
                        // SEAM-25 INV-BIL-31: kept byte for byte for the next cut; the namespace stops here
                        out.kept = out.kept.saturating_add(1);
                        tracing::warn!(
                            scope = "namespace",
                            ns = %ns,
                            producer_kind = "LbRelay",
                            seq = c.seq,
                            class,
                            err.code = code.and_then(ErrorCode::name).unwrap_or("none"),
                            "lb metering: a checkpoint append failed; it is kept for the next cut"
                        );
                        break;
                    }
                }
            }
        }
        out
    }
}
