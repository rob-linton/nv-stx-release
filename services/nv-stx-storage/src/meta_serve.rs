//! The C2 META host of every build that links CP-019 (S1.23 P3b): CP-019's LB adapter on the process runtime, behind
//! the acceptor's [`MetaServe`]. Split out of `meta_host` (the bed's build of it, `bed-config-source` only) so the
//! product META host (`crate::product_meta`) serves C2 through the same rules: each validated META request runs as a
//! task on the process runtime (D37: a session's calls run concurrently), bounded by the envelope's budget and
//! [`MAX_META_CALL`]; a bound that runs out is `ERR_DEADLINE_EXCEEDED` (status 23 through `meta_status_for`). Nothing
//! here logs a body or any key material. The bench read barrier and the crash-replay gate stay bed-only.

use std::sync::Arc;
use std::time::Duration;

use nv_stx_auth::s3cred::{Clock, SecretOpener};
use nv_stx_cp_019_tikv_metadata::lb_adapter::{
    AdapterPorts, EndpointDirectory, GuardStandIns, HolderDirectory, LbAdapter, PolicyStateStore,
    ServeMetaError, ServiceAssignments,
};
use nv_stx_cp_019_tikv_metadata::token_seal::TokenRootRing;
use nv_stx_errors::{NvStxError, err};
use nv_stx_types::ServiceInstanceRef;
use zeroize::Zeroizing;

use crate::acceptor::{MetaDone, MetaFailure, MetaServe};

/// The longest one META call may block its session thread, whatever the envelope's budget.
pub(crate) const MAX_META_CALL: Duration = Duration::from_secs(5);

/// The adapter and the runtime it runs on.
pub(crate) struct MetaHost<E, S, P, G, O, K, R, H> {
    pub(crate) adapter: LbAdapter<E, S, P, G, O, K, R, H>,
    pub(crate) rt: tokio::runtime::Handle,
    /// BENCH CEILING ONLY, NOT CRASH-SAFE: an active bench start's background publications, whose read barrier the
    /// `ResolveRead` and listing calls wait on ([`MetaHost::set_bench`]); unset in every other start.
    #[cfg(feature = "bed-config-source")]
    bench: std::sync::OnceLock<Arc<crate::exec::bench_ack::BenchAck>>,
    /// Option (A), review M1 raised to HIGH by the XO: the start's crash replay finished (set by the exec host). Until
    /// it has, every object read (`ResolveRead`, listing) is refused as unavailable, whatever `object_meta_one_sync`
    /// says now: a crash with it on may have left answered PUTs only the replay publishes. Unset: no exec host, no gate.
    #[cfg(feature = "bed-config-source")]
    replayed: std::sync::OnceLock<Arc<std::sync::atomic::AtomicBool>>,
}

/// BENCH CEILING ONLY: one META call's read barrier (`BenchAck::meta_barrier`), `Err` with the retryable
/// `MD_AUTHORITY_UNAVAILABLE` when the bucket's background publications did not end within `bound`.
#[cfg(feature = "bed-config-source")]
async fn bench_barrier(
    bench: Option<&crate::exec::bench_ack::BenchAck>,
    replayed: Option<&std::sync::atomic::AtomicBool>,
    method: u16,
    body: &[u8],
    bound: Duration,
) -> Result<(), ServeMetaError> {
    if replayed.is_some_and(|r| !r.load(std::sync::atomic::Ordering::Acquire))
        && crate::exec::bench_ack::meta_bucket(method, body).is_some()
    {
        tracing::warn!(
            method,
            "OPTION (A): an object read before the start's crash replay finished; refused as unavailable"
        );
        return Err(ServeMetaError::Failed(
            NvStxError::builder(nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE).build(),
        ));
    }
    match bench {
        Some(b) if !b.meta_barrier(method, body, bound).await => {
            tracing::warn!(
                method,
                "BENCH CEILING: a META read waited out the read barrier; refused as unavailable"
            );
            Err(ServeMetaError::Failed(
                NvStxError::builder(nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE).build(),
            ))
        }
        _ => Ok(()),
    }
}

impl<E, S, P, G, O, K, R, H> MetaHost<E, S, P, G, O, K, R, H> {
    /// A host over `ports`, driven on `rt` (the process runtime; never called from one of its own worker threads).
    #[cfg_attr(
        not(feature = "bed-config-source"),
        allow(dead_code, reason = "only the bed's host is built from its ports")
    )]
    pub(crate) fn new(
        ports: AdapterPorts<E, S, P, G, O, K, R, H>,
        rt: tokio::runtime::Handle,
    ) -> Self {
        Self::from_adapter(LbAdapter::new(ports), rt)
    }

    /// A host over an adapter already built (the product's, `crate::product_meta::build`), driven on `rt`.
    pub(crate) fn from_adapter(
        adapter: LbAdapter<E, S, P, G, O, K, R, H>,
        rt: tokio::runtime::Handle,
    ) -> Self {
        Self {
            adapter,
            rt,
            #[cfg(feature = "bed-config-source")]
            bench: std::sync::OnceLock::new(),
            #[cfg(feature = "bed-config-source")]
            replayed: std::sync::OnceLock::new(),
        }
    }

    /// BENCH CEILING ONLY: puts an active bench start's read barrier in front of the `ResolveRead` and listing calls
    /// (set once, at start, before READY).
    #[cfg(feature = "bed-config-source")]
    pub(crate) fn set_bench(&self, bench: Arc<crate::exec::bench_ack::BenchAck>) {
        let _ = self.bench.set(bench);
    }

    /// Option (A): object reads wait for the start's crash replay, which sets `replayed` (set once, at start).
    #[cfg(feature = "bed-config-source")]
    pub(crate) fn set_replay_gate(&self, replayed: Arc<std::sync::atomic::AtomicBool>) {
        let _ = self.replayed.set(replayed);
    }

    /// The adapter (its ports, for the bed host's tests).
    #[cfg(all(test, feature = "bed-config-source"))]
    pub(crate) fn adapter(&self) -> &LbAdapter<E, S, P, G, O, K, R, H> {
        &self.adapter
    }
}

impl<E, S, P, G, O, K, R, H> MetaServe for MetaHost<E, S, P, G, O, K, R, H>
where
    E: EndpointDirectory + 'static,
    S: ServiceAssignments + 'static,
    P: PolicyStateStore + 'static,
    G: GuardStandIns + 'static,
    O: SecretOpener + 'static,
    K: Clock + 'static,
    R: TokenRootRing + 'static,
    H: HolderDirectory + 'static,
{
    fn serve_meta(
        &self,
        peer: &ServiceInstanceRef,
        method: u16,
        body: &[u8],
        budget: Duration,
    ) -> Result<Zeroizing<Vec<u8>>, MetaFailure> {
        // SEAM-08 INV-RPC-27: the call never outlives the envelope's relative budget (nor the host's own bound)
        let bound = budget.min(MAX_META_CALL);
        // the timer is created inside block_on, where the runtime's context is entered (a `timeout` built on the
        // session thread itself panics: no reactor there)
        let served = self.rt.block_on(async {
            // BENCH CEILING ONLY: a read of a bucket with background publications waits for them first
            #[cfg(feature = "bed-config-source")]
            if let Err(e) = bench_barrier(
                self.bench.get().map(|b| &**b),
                self.replayed.get().map(|r| &**r),
                method,
                body,
                bound,
            )
            .await
            {
                return Ok(Err(e));
            }
            tokio::time::timeout(bound, self.adapter.serve_meta(peer, method, body)).await
        });
        served_outcome(served, method, bound)
    }

    /// D37: the call runs as its own task on the process runtime, so a session's META calls never wait for each other
    /// on its thread; the same bound applies, and `done` gets the outcome [`MetaServe::serve_meta`] returns. D37 item
    /// 3: an async task, no longer a blocking-pool thread parked in `block_on` (CP-019's `serve_meta` future is `Send`,
    /// asserted at compile time in CP-019), so no thread handoff per call.
    fn spawn_meta(
        self: Arc<Self>,
        peer: ServiceInstanceRef,
        method: u16,
        body: Zeroizing<Vec<u8>>,
        budget: Duration,
        done: MetaDone,
    ) {
        let rt = self.rt.clone();
        let bound = budget.min(MAX_META_CALL);
        rt.spawn(async move {
            // BENCH CEILING ONLY: a read of a bucket with background publications waits for them first (on this task)
            #[cfg(feature = "bed-config-source")]
            if let Err(e) = bench_barrier(
                self.bench.get().map(|b| &**b),
                self.replayed.get().map(|r| &**r),
                method,
                &body,
                bound,
            )
            .await
            {
                done(served_outcome(Ok(Err(e)), method, bound));
                return;
            }
            let served =
                tokio::time::timeout(bound, self.adapter.serve_meta(&peer, method, &body)).await;
            done(served_outcome(served, method, bound));
        });
    }
}

/// One META call's outcome as the session reports it: a bound that ran out is `ERR_DEADLINE_EXCEEDED`.
fn served_outcome(
    served: Result<Result<Zeroizing<Vec<u8>>, ServeMetaError>, tokio::time::error::Elapsed>,
    method: u16,
    bound: Duration,
) -> Result<Zeroizing<Vec<u8>>, MetaFailure> {
    match served {
        Ok(Ok(answer)) => Ok(answer),
        Ok(Err(ServeMetaError::MethodUnsupported)) => Err(MetaFailure::MethodUnsupported),
        Ok(Err(ServeMetaError::Failed(e))) => Err(MetaFailure::Failed(e)),
        Err(_) => {
            tracing::warn!(method, bound_ms = ?bound.as_millis(), "META call ran out of its budget");
            Err(MetaFailure::Failed(
                NvStxError::builder(err::ERR_DEADLINE_EXCEEDED).build(),
            ))
        }
    }
}
