// A bed build installs the producer of its `metering` table; only its tests drive this module.
#![cfg_attr(
    feature = "bed-file-identity",
    allow(
        dead_code,
        reason = "a bed build installs its configured producer; only its tests ask"
    )
)]
//! S4.21 5b-2b: the product lb learns its own `LbRelay` producer from storage and meters, failing closed.
//!
//! SEAM-25 owner ruling B2 (no producer without an installed `ProducerId`) is unchanged: a product build now installs
//! the one storage records for it. XO ruling (d) of 17 November 2026 (plan `s421-t5-plan.md`, "XO rulings on the 5b
//! plan"): lb metering is un-gated in a product build and fails closed until the producer is answered; the SEAM-25 B2
//! text is recorded in the daily docs PR. The bed keeps its `metering` table ([`LbMetering::open`]) exactly as before.
//!
//! [`start`] (every CP-021 build; the product start calls it) spawns one task, [`run`], that:
//! 1. asks C2 `OwnMeterProducer` (method 15,[`crate::meta::MetaClient::own_meter_producer`]) with backoff from
//!    [`Timing::first`] doubling to [`Timing::max`] (1 s to 30 s in the product) until it is answered.
//!    `BIL_EVIDENCE_REJECTED` (this lb holds no ACTIVE ingress assignment yet) and every transient failure are asked
//!    again; a storage that does not serve the method (bit 14 not negotiated, so it is never sent, or
//!    `ERR_FEATURE_DISABLED`) is one session's answer (the asks rotate over the META sessions; a rolling upgrade): one
//!    WARN, then asked again at the backoff cap, and the task never ends while the slot is open;
//! 2. builds the [`LbMetering`] of the answered `producer_id` and `producer_index` (kind `LbRelay`) with its period
//!    task, and installs it in the [`MeterSlot`] the pipeline counts through. The S4.20 gate (XO, 17 November 2026,
//!    measure first): only with `metering.append` on (default on since the S4.20 A/B, as in the bed) is the appender (C2
//!    `AppendMeterCheckpoint`, method 7) attached; off, its checkpoints are sealed, inspected and discarded (owner
//!    ruling B1) and the task ends here;
//! 3. with appends on, watches them: once they are refused `BIL_EVIDENCE_REJECTED` for longer than CP-019's record
//!    cache window ([`LbMetering::refused_long`]; the 5b-2a review's MED: an answered id can be superseded when two
//!    storage nodes race on the first create), it asks again, within the same backoff. A different id replaces the
//!    producer; the same id keeps it (its appends go on being retried each cut).
//!
//! Before the producer is answered nothing is counted: the slot is empty and the pipeline's counting point skips the
//! request, as a bed lb without a `metering` table does (B2). Nothing waits on the producer: S3 requests are served
//! throughout.
//!
//! A replaced producer's counts are not carried over: its sealed checkpoints were refused as evidence under the
//! superseded id (and discarded, `append.rs`), and its unsealed series belong to its own (producer, epoch) counter set,
//! which `nv-stx-billing` gives no way to move. It is drained as it is dropped; what it still held is lost, with a
//! WARN, and intake sees the new producer start at its own epoch.

#[cfg(feature = "provider-cp-021")]
use core::num::NonZeroU64;
use std::future::Future;
use std::io;
#[cfg(feature = "provider-cp-021")]
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use nv_stx_errors::ErrorCode;
use nv_stx_metadata::lb_adapter::OwnMeterProducerAnswer;

use super::LbMetering;

/// SEAM-19 §3.9: the product lb's producer epoch counter directory (`ReadWritePaths` of `nv-stx-lb.service`, created
/// by `tmpfiles.d/nv-stx-lb.conf`).
pub(crate) const PRODUCT_STATE_DIR: &str = "/var/lib/nv-stx/producers/nvstx-lb";

/// The budget of one `OwnMeterProducer` call.
pub(crate) const ASK_BUDGET: Duration = Duration::from_secs(10);

/// The asker's pacing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Timing {
    /// The first wait after a failed ask (and after a re-ask that answered the same producer).
    pub(crate) first: Duration,
    /// The longest wait; each one doubles up to it.
    pub(crate) max: Duration,
    /// How often a running producer's appends are checked for a lasting refusal.
    pub(crate) watch: Duration,
    /// A run of at least this many consecutive `BIL_EVIDENCE_REJECTED` append answers ...
    pub(crate) refusals: u32,
    /// ... whose first and latest are at least this far apart is a lasting refusal ([`LbMetering::refused_long`]).
    pub(crate) refusal_span: Duration,
}

impl Timing {
    /// The product's: 1 s doubling to 30 s; the appends checked every 5 s; a lasting refusal is 3 in a row over at
    /// least 10 s, twice CP-019's record-cache window (5 s: a freshly minted producer is accepted by method 7 only
    /// after the cache's next refresh, so refusals inside the window are expected and never re-ask).
    pub(crate) const PRODUCT: Timing = Timing {
        first: Duration::from_secs(1),
        max: Duration::from_secs(30),
        watch: Duration::from_secs(5),
        refusals: 3,
        refusal_span: Duration::from_secs(10),
    };
}

/// The doubling wait.
#[derive(Debug)]
struct Backoff {
    next: Duration,
    timing: Timing,
}

impl Backoff {
    fn new(timing: Timing) -> Backoff {
        Backoff {
            next: timing.first,
            timing,
        }
    }

    /// The wait now; the next one doubles, up to the cap.
    fn next(&mut self) -> Duration {
        let now = self.next;
        self.next = now.saturating_mul(2).min(self.timing.max);
        now
    }

    fn reset(&mut self) {
        self.next = self.timing.first;
    }
}

/// Why one ask failed, as the asker acts on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AskError {
    /// The storage this ask reached does not serve `OwnMeterProducer`: bit 14 `meta.meter-checkpoint` is not negotiated
    /// on its session (never sent), or it answered `ERR_FEATURE_DISABLED`. That session only: asked again at the
    /// backoff cap (another storage may serve it), one WARN per process.
    Unavailable(&'static str),
    /// `BIL_EVIDENCE_REJECTED`: this lb is not assigned (yet); asked again.
    NotAssigned,
    /// Anything else (a lost session, a timeout, `MD_CONFLICT`, another code); asked again.
    Failed {
        /// A stable class name for the log.
        class: &'static str,
        /// The peer's code, when it answered one.
        code: Option<ErrorCode>,
    },
}

/// One ask's future.
pub(crate) type AskFuture<'a> =
    Pin<Box<dyn Future<Output = Result<OwnMeterProducerAnswer, AskError>> + Send + 'a>>;

/// Where the lb's own producer is asked: C2 method 15 ([`MetaSource`]), a scripted double in tests.
pub(crate) trait ProducerSource: Send + Sync {
    /// Asks once.
    fn ask(&self) -> AskFuture<'_>;
}

/// The lb's source: C2 `OwnMeterProducer` over the META sessions, with no envelope scope.
#[cfg(feature = "provider-cp-021")]
pub(crate) struct MetaSource {
    /// The META client (shared places with the pipeline's).
    pub(crate) meta: crate::meta::MetaClient,
    /// The configuration generation of the envelopes.
    pub(crate) config_generation: NonZeroU64,
}

#[cfg(feature = "provider-cp-021")]
impl ProducerSource for MetaSource {
    fn ask(&self) -> AskFuture<'_> {
        Box::pin(async move {
            use crate::meta::{InfraHeader, MetaError, OWN_PRODUCER_UNNEGOTIATED};
            use crate::serve::respond::Entropy;
            use nv_stx_errors::{Deadline, bil, err};
            use nv_stx_kernel::ids;
            use nv_stx_types::id::RequestKind;
            // a request ID of its own, minted by the lb kernel (as an append's is, `append::MetaSink`)
            let request_id =
                ids::mint::<ids::Lb, RequestKind>(&mut Entropy::new()).map_err(|_| {
                    AskError::Failed {
                        class: "request-id",
                        code: None,
                    }
                })?;
            let h = InfraHeader {
                request_id,
                deadline: Deadline::after(std::time::Instant::now(), ASK_BUDGET),
                trace: super::super::root_trace(
                    &request_id,
                    nv_stx_telemetry::TraceFlags::default(),
                ),
                config_generation: self.config_generation,
            };
            self.meta.own_meter_producer(&h).await.map_err(|e| match e {
                MetaError::Refused { rule, .. } if rule == OWN_PRODUCER_UNNEGOTIATED => {
                    AskError::Unavailable("bit 14 meta.meter-checkpoint is not negotiated")
                }
                MetaError::Peer { error, .. } if error.code == err::ERR_FEATURE_DISABLED => {
                    AskError::Unavailable("storage answered ERR_FEATURE_DISABLED")
                }
                MetaError::Peer { error, .. } if error.code == bil::BIL_EVIDENCE_REJECTED => {
                    AskError::NotAssigned
                }
                MetaError::Peer { error, .. } => AskError::Failed {
                    class: "peer",
                    code: Some(error.code),
                },
                other => AskError::Failed {
                    class: other.class(),
                    code: None,
                },
            })
        })
    }
}

/// The producer the pipeline counts through: empty until one is installed (a product lb before `OwnMeterProducer` is
/// answered, or any lb without a producer), then the current one. Clones share it. Once [`MeterSlot::close`]d (the
/// orderly end), nothing more is installed.
#[derive(Clone, Debug, Default)]
pub(crate) struct MeterSlot(Arc<Slot>);

#[derive(Debug, Default)]
struct Slot {
    current: RwLock<Option<Arc<LbMetering>>>,
    closed: AtomicBool,
}

impl MeterSlot {
    /// A slot holding `m` from the start (the bed's producer, or none).
    pub(crate) fn fixed(m: Option<Arc<LbMetering>>) -> MeterSlot {
        MeterSlot(Arc::new(Slot {
            current: RwLock::new(m),
            closed: AtomicBool::new(false),
        }))
    }

    /// The current producer, if any.
    pub(crate) fn get(&self) -> Option<Arc<LbMetering>> {
        self.0
            .current
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Installs `m`, returning the producer it replaces; refused (`Err(m)`) once the slot is closed.
    ///
    /// # Errors
    /// The slot is closed: `m` is handed back.
    pub(crate) fn install(
        &self,
        m: Arc<LbMetering>,
    ) -> Result<Option<Arc<LbMetering>>, Arc<LbMetering>> {
        let mut g = self
            .0
            .current
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if self.0.closed.load(Ordering::Acquire) {
            return Err(m);
        }
        Ok(g.replace(m))
    }

    /// Closes the slot to installs and returns the current producer (the one the orderly end drains). Idempotent.
    pub(crate) fn close(&self) -> Option<Arc<LbMetering>> {
        let g = self
            .0
            .current
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        self.0.closed.store(true, Ordering::Release);
        g.clone()
    }

    /// Whether [`MeterSlot::close`] ran.
    pub(crate) fn is_closed(&self) -> bool {
        self.0.closed.load(Ordering::Acquire)
    }
}

/// Builds the producer of an answer: opens it (its epoch from the state directory), attaches its appender and starts
/// its period task.
pub(crate) type Make =
    Box<dyn Fn(&OwnMeterProducerAnswer) -> io::Result<Arc<LbMetering>> + Send + Sync>;

/// The asker (module documentation): until `slot` closes, or storage turns out not to serve the method.
pub(crate) async fn run(
    source: Arc<dyn ProducerSource>,
    slot: MeterSlot,
    make: Make,
    timing: Timing,
) {
    let mut backoff = Backoff::new(timing);
    // one WARN per process for a storage that does not serve method 15
    let mut warned_unavailable = false;
    loop {
        // 1. ask until answered
        let mut attempts: u64 = 0;
        let answer = loop {
            if slot.is_closed() {
                return;
            }
            attempts = attempts.saturating_add(1);
            match source.ask().await {
                Ok(a) => break a,
                Err(AskError::Unavailable(why)) => {
                    // SEAM-25 INV-BIL-30: no producer is installed without an answer; the lb serves on, uncounted.
                    // The asks rotate over the META sessions, so this is one storage's answer (a rolling upgrade):
                    // asked again at the cap, never given up while the slot is open (pilot review MED, q134)
                    if !warned_unavailable {
                        warned_unavailable = true;
                        tracing::warn!(
                            scope = "node",
                            producer_kind = "LbRelay",
                            why,
                            metering = slot.get().is_some(),
                            retry_ms = u64::try_from(timing.max.as_millis()).unwrap_or(u64::MAX),
                            "lb metering: a storage does not serve OwnMeterProducer; asked again at the backoff cap \
                             (another storage may serve it)"
                        );
                    }
                    tokio::time::sleep(timing.max).await;
                }
                Err(e) => {
                    let wait = backoff.next();
                    // rate-limited: the 1st, 2nd, 4th, 8th ... failed ask in a row
                    if attempts.is_power_of_two() {
                        let (class, code) = match e {
                            AskError::NotAssigned => ("not-assigned", None),
                            AskError::Failed { class, code } => (class, code),
                            AskError::Unavailable(_) => ("unavailable", None),
                        };
                        tracing::warn!(
                            scope = "node",
                            producer_kind = "LbRelay",
                            class,
                            err.code = code.and_then(ErrorCode::name).unwrap_or("none"),
                            attempts,
                            retry_ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX),
                            metering = slot.get().is_some(),
                            "lb metering: OwnMeterProducer not answered; asked again after the backoff"
                        );
                    }
                    tokio::time::sleep(wait).await;
                }
            }
        };
        // 2. install it, unless it is the producer already running
        let current = slot.get();
        if current
            .as_ref()
            .is_some_and(|m| m.producer_id() == answer.producer_id)
        {
            drop(current);
            let wait = backoff.next();
            tracing::warn!(
                scope = "node",
                producer_kind = "LbRelay",
                producer_index = answer.producer_index,
                assignment_generation = answer.assignment_generation.get(),
                retry_ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX),
                "lb metering: OwnMeterProducer answered the producer whose appends are refused; it keeps appending \
                 and is asked again after the backoff if the refusals go on"
            );
            tokio::time::sleep(wait).await;
        } else {
            let replacing = current.is_some();
            drop(current);
            match make(&answer) {
                Ok(m) => match slot.install(m) {
                    Ok(old) => {
                        tracing::info!(
                            scope = "node",
                            producer_kind = "LbRelay",
                            producer_index = answer.producer_index,
                            assignment_generation = answer.assignment_generation.get(),
                            replacing,
                            "lb metering: the producer storage answered (OwnMeterProducer) is installed; requests are \
                             counted and checkpoints appended from here on"
                        );
                        if old.is_some() {
                            // SEAM-25 INV-BIL-04: never lost silently: the superseded producer's counts are not
                            // carried over (module documentation)
                            tracing::warn!(
                                scope = "node",
                                producer_kind = "LbRelay",
                                "lb metering: the superseded producer is drained; what it still held is not appended \
                                 (its appends were refused as evidence)"
                            );
                        }
                        drop(old);
                        backoff.reset();
                    }
                    Err(_closed) => return,
                },
                Err(e) => {
                    let wait = backoff.next();
                    tracing::warn!(
                        scope = "node",
                        producer_kind = "LbRelay",
                        error = %e,
                        retry_ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX),
                        "lb metering: the answered producer cannot start; asked again after the backoff"
                    );
                    tokio::time::sleep(wait).await;
                    continue;
                }
            }
        }
        // 3. watch its appends until they are refused for longer than the cache window; a producer that does not
        // append (the S4.20 gate: `metering.append` off) is never refused, so there is nothing to watch
        if !slot.get().is_some_and(|m| m.appends()) {
            return;
        }
        loop {
            tokio::time::sleep(timing.watch).await;
            if slot.is_closed() {
                return;
            }
            if slot
                .get()
                .is_some_and(|m| m.refused_long(timing.refusals, timing.refusal_span))
            {
                tracing::warn!(
                    scope = "node",
                    producer_kind = "LbRelay",
                    "lb metering: the producer's appends are refused as evidence past the record cache window; \
                     OwnMeterProducer is asked again"
                );
                break;
            }
            // an append was accepted since (or none refused): the next re-ask starts from the first wait
            backoff.reset();
        }
    }
}

/// The product wiring (XO ruling (d), 17 November 2026): an empty [`MeterSlot`] for the pipeline, and the asker on the
/// current runtime over `meta`, whose producers keep their epoch counter in `state_dir`, read `clock` and, only with
/// `append` (`metering.append`, the S4.20 gate), append through `meta` (scoped by `endpoints`). Without a current
/// runtime, the slot stays empty (an ERROR line).
#[cfg(feature = "provider-cp-021")]
pub(crate) fn start(
    meta: crate::meta::MetaClient,
    endpoints: super::super::EndpointDirectory,
    config_generation: NonZeroU64,
    clock: Option<super::HeadClock>,
    state_dir: PathBuf,
    append: bool,
    timing: Timing,
) -> MeterSlot {
    let slot = MeterSlot::default();
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        tracing::error!(
            "lb metering: no runtime is current; OwnMeterProducer is never asked and nothing is counted"
        );
        return slot;
    };
    let sink: Arc<dyn super::append::MeterSink> = Arc::new(super::append::MetaSink {
        meta: meta.clone(),
        endpoints,
        config_generation,
    });
    let source: Arc<dyn ProducerSource> = Arc::new(MetaSource {
        meta,
        config_generation,
    });
    let on = handle.clone();
    let period = Duration::from_millis(
        u64::try_from(nv_stx_billing::producer::CHECKPOINT_PERIOD_MS).unwrap_or(60_000),
    );
    let make: Make = Box::new(move |a: &OwnMeterProducerAnswer| {
        let m = Arc::new(LbMetering::open_assigned(
            a.producer_id,
            a.producer_index,
            &state_dir,
            clock,
        )?);
        // S4.20 gate: with `metering.append`, the appender before the first cut (as the bed's); off, owner ruling B1
        if append {
            m.attach(Arc::clone(&sink), on.clone());
        }
        m.spawn_period(period)?;
        Ok(m)
    });
    tracing::info!(
        scope = "node",
        producer_kind = "LbRelay",
        append,
        "lb metering: asking storage for this lb's producer (OwnMeterProducer); nothing is counted until it answers"
    );
    handle.spawn(run(source, slot.clone(), make, timing));
    slot
}

#[cfg(test)]
mod tests;
