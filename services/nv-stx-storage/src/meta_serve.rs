//! The C2 META host of every build that links CP-019 (S1.23 P3b): CP-019's LB adapter on the process runtime, behind
//! the acceptor's [`MetaServe`]. Split out of `meta_host` (the bed's build of it, `bed-config-source` only) so the
//! product META host (`crate::product_meta`) serves C2 through the same rules: each validated META request runs as a
//! task on the process runtime (D37: a session's calls run concurrently), bounded by the envelope's budget and
//! [`MAX_META_CALL`]; a bound that runs out is `ERR_DEADLINE_EXCEEDED` (status 23 through `meta_status_for`). Nothing
//! here logs a body or any key material. The bench read barrier stays bed-only; the crash-replay gate is in every
//! `data-path` build (P3b-2 S4).

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use nv_stx_auth::s3cred::{Clock, SecretOpener};
use nv_stx_cp_019_tikv_metadata::authority::TikvAuthority;
use nv_stx_cp_019_tikv_metadata::lb_adapter::exec_reads::{HeldScoped, HeldSnapshot};
use nv_stx_cp_019_tikv_metadata::lb_adapter::{
    EndpointDirectory, GuardStandIns, HolderDirectory, LbAdapter, PolicyStateStore, ServeMetaError,
    ServiceAssignments,
};
use nv_stx_cp_019_tikv_metadata::token_seal::TokenRootRing;
use nv_stx_errors::{NvStxError, err};
use nv_stx_metadata::authority::MetadataScope;
use nv_stx_object_io::pipeline::get::{HeldRead, SnapshotSource};
use nv_stx_types::ServiceInstanceRef;
use zeroize::Zeroizing;

use crate::acceptor::{MetaDone, MetaFailure, MetaServe};

/// The one CP-019 `TikvAuthority` (one PD client) of a build, shared by the META host and the GET engine (D9 E2b
/// task 6; moved here from the bed's `meta_host` by P3b-2 S4, so the exec server compiles in a product build).
/// Storage's own type: it delegates `PolicyStateStore` for the adapter, and object-io's `SnapshotSource` for the GET
/// engine, the latter through `TikvAuthority`'s own `SnapshotSource` (the `MetadataAuthority` blanket), so the
/// fresh-timestamp rule stays in one place. It implements no `MetadataAuthority` itself, so the two impls never
/// overlap.
#[derive(Clone)]
pub(crate) struct SharedAuthority(pub(crate) Arc<TikvAuthority>);

impl SharedAuthority {
    /// The one `TikvAuthority`: D9-4's PUT arm publishes through it (`MdPublisher`), so a PUT's records are the ones
    /// the GET engine and the lb's `ResolveRead` read.
    pub(crate) fn authority(&self) -> &TikvAuthority {
        &self.0
    }
}

/// SEAM-03 §3.14 (WP-D3-02 task 3; S6.29-P2 closes XO residual R-GC): the GC coordinator thread of a process whose
/// authority holds an MVCC broker lease, for the life of the process, beside that lease's one keeper (the bed's
/// `exec::serve` `spawn_gc`, the product's `product_meta::serve`). Every `coordinator_renew_every` it ticks the single-
/// epoch `GcCoordinator`: at most one instance of the deployment holds the coordinator epoch (CAS in the transaction
/// that writes the safe point), and only that one advances the safe point, once per `cycle`, to the minimum over every
/// broker lease's active set (Active and in-grace Expired rows), never past `now - min_mvcc_history`; a coordinator
/// whose epoch is not current does not advance. Answers whether the thread started: `false` without a broker lease
/// (nothing to coordinate under) or when the thread could not start (logged; this instance then never advances the safe
/// point, and another instance's coordinator still can).
pub(crate) fn spawn_gc_coordinator(meta: SharedAuthority, rt: tokio::runtime::Handle) -> bool {
    use nv_stx_cp_019_tikv_metadata::gc_safepoint::{GcConfig, Tick};
    let Some(coordinator) = gc_coordinator(meta.authority().gc_lease()) else {
        return false;
    };
    let cfg = GcConfig::default();
    let spawned = std::thread::Builder::new()
        .name("nvstx-mvcc-gc".into())
        .spawn(move || {
            let mut last = None;
            loop {
                std::thread::sleep(cfg.coordinator_renew_every);
                let t = rt.block_on(meta.authority().gc_tick(&coordinator));
                // a role change is worth one line; a steady state is not
                let role = std::mem::discriminant(&t);
                if last != Some(role) {
                    tracing::info!(tick = ?t, "storage: MVCC GC coordinator");
                    last = Some(role);
                }
                if let Tick::Advanced { .. } = t {
                    tracing::debug!(tick = ?t, "storage: MVCC GC cycle");
                }
            }
        });
    if spawned.is_err() {
        tracing::error!(
            "storage: the MVCC GC coordinator thread did not start; this instance never advances the safe point"
        );
        return false;
    }
    true
}

/// The GC coordinator of a process: one exactly when its authority holds an MVCC broker `lease`, as that broker
/// instance, at the seam's timings (`GcConfig::default`, the timings the product and the bed register their leases
/// with: `product_meta::connect`, `meta_host`).
fn gc_coordinator(
    lease: Option<&Arc<nv_stx_cp_019_tikv_metadata::gc_safepoint::BrokerLease>>,
) -> Option<nv_stx_cp_019_tikv_metadata::gc_safepoint::GcCoordinator> {
    use nv_stx_cp_019_tikv_metadata::gc_safepoint::{GcConfig, GcCoordinator};
    lease.map(|l| GcCoordinator::new(l.instance(), GcConfig::default()))
}

impl PolicyStateStore for SharedAuthority {
    type Snapshot = <TikvAuthority as PolicyStateStore>::Snapshot;

    fn snapshot(&self) -> impl Future<Output = Result<Self::Snapshot, NvStxError>> + Send {
        PolicyStateStore::snapshot(&*self.0)
    }

    // S4.2 C1: the broker's CountVersions reaches TikvAuthority's lease-protected count (never the refusing default)
    fn count_versions_now(
        &self,
        ns: &nv_stx_types::NamespaceScope,
        bucket: nv_stx_types::id::BucketId,
        deadline: nv_stx_errors::Deadline,
    ) -> impl Future<
        Output = Result<
            nv_stx_cp_019_tikv_metadata::count_versions::BucketVersionCount,
            NvStxError,
        >,
    > + Send {
        PolicyStateStore::count_versions_now(&*self.0, ns, bucket, deadline)
    }
}

impl SnapshotSource for SharedAuthority {
    type Snap<'a> = <TikvAuthority as SnapshotSource>::Snap<'a>;

    fn open_snapshot<'a>(
        &'a self,
        scope: &'a MetadataScope,
    ) -> impl Future<Output = Result<Self::Snap<'a>, NvStxError>> + Send + 'a {
        SnapshotSource::open_snapshot(&*self.0, scope)
    }
}

/// D37 item 2: the snapshot a GET's exec view read at, handed to the GET engine (`GetEngine::get_held`) so that its
/// resolve reads at the same timestamp: one TSO per GET for the view and the resolve, not two. Only the exec server
/// (`data-path`) builds one.
#[cfg_attr(
    not(feature = "data-path"),
    allow(dead_code, reason = "only the exec server builds it")
)]
#[derive(Debug)]
pub(crate) struct HeldView(pub(crate) HeldSnapshot);

impl HeldRead for HeldView {
    type Snap = HeldScoped;

    fn scoped(self, scope: &MetadataScope) -> Result<Self::Snap, NvStxError> {
        self.0.into_scoped(scope)
    }
}

/// The longest one META call may block its session thread, whatever the envelope's budget.
pub(crate) const MAX_META_CALL: Duration = Duration::from_secs(5);

/// The adapter and the runtime it runs on.
pub(crate) struct MetaHost<E, S, P, G, O, K, R, H> {
    pub(crate) adapter: LbAdapter<E, S, P, G, O, K, R, H>,
    pub(crate) rt: tokio::runtime::Handle,
    /// The process's background publications (option (A) one-sync, or the bed's BENCH CEILING), whose read barrier the
    /// `ResolveRead` and listing calls wait on ([`MetaHost::set_bench`]); unset when neither is on. S1.23 P3b-2 S6:
    /// every `data-path` build (a product start sets it when one-sync is on).
    #[cfg(feature = "data-path")]
    pub(crate) bench: std::sync::OnceLock<Arc<crate::exec::bench_ack::BenchAck>>,
    /// Option (A), review M1 raised to HIGH by the XO: the start's crash replay finished (set by the exec host). Until
    /// it has, every object read (`ResolveRead`, listing) is refused as unavailable, whatever `object_meta_one_sync`
    /// says now: a crash with it on may have left answered PUTs only the replay publishes. Unset: no exec host, no gate.
    /// (P3b-2 S4: every `data-path` build; a product exec host sets it from S5.)
    #[cfg(feature = "data-path")]
    pub(crate) replayed: std::sync::OnceLock<Arc<std::sync::atomic::AtomicBool>>,
    /// S6.23 M5a (S6.23 L1: every CP-019 build): the read C2 `ReadClusterMembership` (method 14) answers from
    /// ([`MetaHost::set_membership`], set by the bed's start and the product's); unset, the method is
    /// `METHOD_UNSUPPORTED`.
    pub(crate) membership: std::sync::OnceLock<MembershipRead>,
}

/// The ClusterMembership record and its revision (`None`: no record), as C2 `ReadClusterMembership` reads it.
type MembershipAnswer = Result<
    Option<(
        nv_stx_metadata::records::cluster_membership::ClusterMembership,
        u64,
    )>,
    NvStxError,
>;

/// S6.23 L1: the read behind C2 `ReadClusterMembership` ([`membership_read`] over the start's one authority).
pub(crate) type MembershipRead =
    Arc<dyn Fn() -> std::pin::Pin<Box<dyn Future<Output = MembershipAnswer> + Send>> + Send + Sync>;

/// The membership read over `authority` (TikvAuthority::cluster_membership, one fresh snapshot per call).
pub(crate) fn membership_read(authority: Arc<TikvAuthority>) -> MembershipRead {
    Arc::new(move || {
        let authority = Arc::clone(&authority);
        Box::pin(async move { authority.cluster_membership().await })
    })
}

/// S6.23 M5a: C2 `ReadClusterMembership` over `read`: the request body must be the record's key; the answer is the
/// stored value re-encoded through SEAM-03's codec at its revision (empty when no record exists), which the lb decodes
/// with the same codec. A read only: the lb routes by it, and storage's own gates stay the safety line.
async fn read_cluster_membership(
    read: &MembershipRead,
    body: &[u8],
) -> Result<Zeroizing<Vec<u8>>, ServeMetaError> {
    read_membership_keyed(body, async |key| {
        use nv_stx_metadata::records::cluster_membership::encode_cluster_membership;
        match read().await.map_err(ServeMetaError::Failed)? {
            None => Ok(Zeroizing::new(Vec::new())),
            Some((record, revision)) => encode_cluster_membership(&key, &record, revision)
                .map(Zeroizing::new)
                .map_err(|_| internal()),
        }
    })
    .await
}

/// [`read_cluster_membership`]'s key check: `read` (the record's read, given its key) runs only when `body` is exactly
/// the ClusterMembership key; any other body (one byte changed, empty) is `MD_KEY_MALFORMED` with nothing read.
pub(crate) async fn read_membership_keyed<F>(
    body: &[u8],
    read: F,
) -> Result<Zeroizing<Vec<u8>>, ServeMetaError>
where
    F: AsyncFnOnce(Vec<u8>) -> Result<Zeroizing<Vec<u8>>, ServeMetaError>,
{
    let key = nv_stx_metadata::records::cluster_membership::cluster_membership_key()
        .map_err(|_| internal())?;
    if body != key.as_slice() {
        return Err(ServeMetaError::Failed(
            NvStxError::builder(nv_stx_errors::md::MD_KEY_MALFORMED).build(),
        ));
    }
    read(key).await
}

fn internal() -> ServeMetaError {
    ServeMetaError::Failed(NvStxError::builder(err::ERR_INTERNAL).build())
}

/// BENCH CEILING ONLY: one META call's read barrier (`BenchAck::meta_barrier`), `Err` with the retryable
/// `MD_AUTHORITY_UNAVAILABLE` when the earlier background publications of the keys it reads (S6.25: per key, never the
/// whole bucket) did not end within `bound`. Before it, option
/// (A)'s replay gate (every `data-path` build): an object read before the start's crash replay finished is refused alike.
#[cfg(feature = "data-path")]
async fn bench_barrier(
    bench: Option<&crate::exec::bench_ack::BenchAck>,
    replayed: Option<&std::sync::atomic::AtomicBool>,
    method: u16,
    body: &[u8],
    bound: Duration,
) -> Result<(), ServeMetaError> {
    if replayed.is_some_and(|r| !r.load(std::sync::atomic::Ordering::Acquire))
        && crate::exec::bench_ack::meta_read(method, body).is_some()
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

/// S6.23 MAJOR-B (`crate::exec::held_keys`): a `ResolveRead` that answers not found (`ERR_CONCEALED_NOT_FOUND`) answers
/// the retryable `MD_AUTHORITY_UNAVAILABLE` (S3 503, the same refusal as the read barrier's) when the key is held by
/// this node (its own held set, `crate::exec::held_keys::not_found_held`). Every other answer passes.
#[cfg(feature = "data-path")]
pub(crate) fn held_not_found(
    bench: Option<&crate::exec::bench_ack::BenchAck>,
    method: u16,
    body: &[u8],
    served: Result<Zeroizing<Vec<u8>>, ServeMetaError>,
) -> Result<Zeroizing<Vec<u8>>, ServeMetaError> {
    let Err(ServeMetaError::Failed(e)) = &served else {
        return served;
    };
    if method != nv_stx_cp_019_tikv_metadata::lb_adapter::method::RESOLVE_READ
        || e.code() != err::ERR_CONCEALED_NOT_FOUND
    {
        return served;
    }
    let (Some(b), Ok(r)) = (
        bench,
        nv_stx_metadata::lb_adapter::wire::decode_resolve_read(body),
    ) else {
        return served;
    };
    if crate::exec::held_keys::not_found_held(&b.held, &r.ctx.scope, r.bucket.as_bytes(), &r.key) {
        return Err(ServeMetaError::Failed(
            crate::exec::held_keys::held_refusal(),
        ));
    }
    served
}

impl<E, S, P, G, O, K, R, H> MetaHost<E, S, P, G, O, K, R, H> {
    /// A host over `ports`, driven on `rt` (the process runtime; never called from one of its own worker threads). Since
    /// S4.20 slice 1 the bed's start builds its adapter first (`with_meter`) and uses [`Self::from_adapter`]; the
    /// tests build theirs from ports.
    #[cfg(test)]
    pub(crate) fn new(
        ports: nv_stx_cp_019_tikv_metadata::lb_adapter::AdapterPorts<E, S, P, G, O, K, R, H>,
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
            #[cfg(feature = "data-path")]
            bench: std::sync::OnceLock::new(),
            #[cfg(feature = "data-path")]
            replayed: std::sync::OnceLock::new(),
            membership: std::sync::OnceLock::new(),
        }
    }

    /// S6.23 M5a: serves C2 `ReadClusterMembership` from `read` ([`membership_read`]; set once, at start, by the bed's
    /// start and, since S6.23 L1, the product's `crate::product_meta::serve`).
    pub(crate) fn set_membership(&self, read: MembershipRead) {
        let _ = self.membership.set(read);
    }

    /// Puts the process's background-publication read barrier (option (A) one-sync, or the bed's BENCH CEILING) in front
    /// of the `ResolveRead` and listing calls (set once, at start, before READY).
    #[cfg(feature = "data-path")]
    pub(crate) fn set_bench(&self, bench: Arc<crate::exec::bench_ack::BenchAck>) {
        let _ = self.bench.set(bench);
    }

    /// The background-publication barrier, when the start set one ([`Self::set_bench`]).
    #[cfg(feature = "data-path")]
    fn bench(&self) -> Option<&crate::exec::bench_ack::BenchAck> {
        self.bench.get().map(|b| &**b)
    }

    /// Option (A): object reads wait for the start's crash replay, which sets `replayed` (set once, at start; the bed's
    /// exec host, or a product start's from P3b-2 S5).
    #[cfg(feature = "data-path")]
    pub(crate) fn set_replay_gate(&self, replayed: Arc<std::sync::atomic::AtomicBool>) {
        let _ = self.replayed.set(replayed);
    }

    /// S4.2: the same host whose broker search admits the linked CP-018 for namespaces that select exactly `release`
    /// (`authz.cp018_provider`). `None` admits nothing, so a namespace that selects a provider stays 503
    /// `AUZ_EVALUATOR_UNAVAILABLE` in CP-019, as before.
    #[cfg(feature = "provider-cp-018")]
    #[must_use]
    pub(crate) fn with_cp018(
        mut self,
        release: Option<nv_stx_types::profile::ProviderRef>,
    ) -> Self {
        if let Some(release) = release {
            self.adapter = self.adapter.with_authz_providers(cp018_providers(release));
        }
        self
    }

    /// S1.17: the start's admission step, the same on the bed's host (`meta_host::build`) and the product's
    /// (`product_meta::serve`): [`Self::with_cp018`] with the release `cfg` names (`authz.cp018_provider`), logged. A
    /// stand-in for SEAM-16 package admission.
    #[cfg(feature = "provider-cp-018")]
    #[must_use]
    pub(crate) fn with_configured_cp018(self, cfg: &crate::config::StorageConfig) -> Self {
        // SEAM-14 INV-AUZ-62: only the configured release is admitted; with none configured nothing is, and a namespace
        // that selects a provider stays 503
        if let Some(release) = cfg.cp018_provider {
            tracing::info!(
                release = %release.release.to_text(),
                "broker search: CP-018 admitted for namespaces selecting this release"
            );
        }
        self.with_cp018(cfg.cp018_provider)
    }

    /// The adapter (its ports, for the bed host's tests).
    #[cfg(all(test, feature = "bed-config-source"))]
    pub(crate) fn adapter(&self) -> &LbAdapter<E, S, P, G, O, K, R, H> {
        &self.adapter
    }
}

/// S4.2: the broker's admitted authorization providers: CP-018's product evaluator exactly when the namespace's
/// selected `ProviderRef` is `release`, and nothing for any other selection (the lb's admission rule,
/// `pipeline::authz::admitted`). A stand-in for SEAM-16 package admission.
#[cfg(feature = "provider-cp-018")]
pub(crate) fn cp018_providers(
    release: nv_stx_types::profile::ProviderRef,
) -> nv_stx_cp_019_tikv_metadata::lb_adapter::AuthzProviders {
    Arc::new(move |selected: &nv_stx_types::profile::ProviderRef| {
        // SEAM-14 INV-AUZ-62: only the exact release this storage admitted decides; never a default evaluator
        (*selected == release).then(|| {
            Arc::new(nv_stx_cp_018_authz::bucket_policy::ProductPolicyEvaluator)
                as Arc<dyn nv_stx_auth::decision::AuthorizationEvaluator>
        })
    })
}

impl<E, S, P, G, O, K, R, H> MetaHost<E, S, P, G, O, K, R, H>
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
    /// One C2 call: S6.23 M5a's `ReadClusterMembership` when the start set its authority ([`Self::set_membership`]),
    /// every other method (and method 14 without it, `METHOD_UNSUPPORTED`) through CP-019's adapter.
    async fn serve_c2(
        &self,
        peer: &ServiceInstanceRef,
        method: u16,
        body: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, ServeMetaError> {
        if u32::from(method) == nv_stx_rpc::meta::method::READ_CLUSTER_MEMBERSHIP
            && let Some(read) = self.membership.get()
        {
            return read_cluster_membership(read, body).await;
        }
        self.adapter.serve_meta(peer, method, body).await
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
            // option (A)'s replay gate, then (BENCH CEILING ONLY) a read of a bucket with background publications
            // waits for them first
            #[cfg(feature = "data-path")]
            if let Err(e) = bench_barrier(
                self.bench(),
                self.replayed.get().map(|r| &**r),
                method,
                body,
                bound,
            )
            .await
            {
                return Ok(Err(e));
            }
            tokio::time::timeout(bound, async {
                let served = self.serve_c2(peer, method, body).await;
                // S6.23 MAJOR-B: a not-found read of a key a member may still hold answers retryable instead
                #[cfg(feature = "data-path")]
                let served = held_not_found(self.bench(), method, body, served);
                served
            })
            .await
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
            // option (A)'s replay gate, then (BENCH CEILING ONLY) a read of a bucket with background publications
            // waits for them first (on this task)
            #[cfg(feature = "data-path")]
            if let Err(e) = bench_barrier(
                self.bench(),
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
            let served = tokio::time::timeout(bound, async {
                let served = self.serve_c2(&peer, method, &body).await;
                // S6.23 MAJOR-B: a not-found read of a key a member may still hold answers retryable instead
                #[cfg(feature = "data-path")]
                let served = held_not_found(self.bench(), method, &body, served);
                served
            })
            .await;
            done(served_outcome(served, method, bound));
        });
    }

    /// (S4.20 slice 1) Only an adapter built `with_meter` (the bed host's, `meta_host::build`, and since S4.21 5a the
    /// product host's, `product_meta::build`) serves method 7.
    fn serves_meter(&self) -> bool {
        self.adapter.serves_meter()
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

// S4.2, S1.17: the broker search in a CP-018 namespace through `with_cp018` and the start's `with_configured_cp018`, in
// every build with CP-018 linked (the file gates itself on `provider-cp-018`)
// S4.2 (XO MAJOR, 17 November 2026): storage.broker.local is served by the META host of every build that links
// CP-019, the product's (`product_meta::serve`) as well as the bed's, so this impl is not bed-only
impl<E, S, P, G, O, K, R, H> crate::broker::BrokerServe for MetaHost<E, S, P, G, O, K, R, H>
where
    E: EndpointDirectory + Send + Sync + 'static,
    S: ServiceAssignments + Send + Sync + 'static,
    P: PolicyStateStore + Send + Sync + 'static,
    G: GuardStandIns + Send + Sync + 'static,
    O: Send + Sync + 'static,
    K: Clock + Send + Sync + 'static,
    R: TokenRootRing + Send + Sync + 'static,
    H: HolderDirectory + Send + Sync + 'static,
{
    /// S4.2 c: one broker call on the process runtime from the connection's own thread (never a runtime worker),
    /// bounded by [`crate::broker::CALL_BOUND`] (a version count by [`crate::broker::COUNT_CALL_BOUND`]).
    fn serve_broker(&self, role: nv_stx_types::topology::ServiceRole, body: &[u8]) -> Vec<u8> {
        let bound = crate::broker::bound_for(body);
        // S6.25 (q77): a search reads published heads, so it waits for every publication answered before it, as LIST
        // and ResolveRead do (BENCH CEILING ONLY; this thread is the connection's own, never a runtime worker)
        // OQ-D0-17 (B) slice 1: the meta-health read reads PD's view, no published head, so it never waits on the barrier
        #[cfg(feature = "data-path")]
        if !crate::broker::is_meta_health(body)
            && let Err(code) = search_barrier(
                self.bench.get().map(|b| &**b),
                self.replayed.get().map(|r| &**r),
            )
        {
            return crate::broker::refusal(code);
        }
        let served = self.rt.block_on(async {
            tokio::time::timeout(bound, self.adapter.serve_broker(role, body)).await
        });
        served.unwrap_or_else(|_| {
            tracing::warn!(bound_ms = ?bound.as_millis(), "broker call ran out of its bound");
            crate::broker::deadline_refusal()
        })
    }
}

/// The longest a broker search waits for earlier answered publications: half its [`crate::broker::CALL_BOUND`], so
/// the search itself keeps the other half.
#[cfg(feature = "data-path")]
const SEARCH_BARRIER: Duration = Duration::from_millis(500);

/// S6.25 (q77): the gate of one broker search (`POST /v1/search`). Before the start's crash replay finished it is
/// refused with the retryable `MD_AUTHORITY_UNAVAILABLE` (the replay may still publish answered PUTs the search would
/// miss); then it waits for every background publication answered before it arrived, of any bucket (the request names
/// its bucket by name, which only CP-019 resolves), at most [`SEARCH_BARRIER`] (E4: never for PUTs answered after it),
/// and is refused the same way when that runs out. So an object a client was answered for before the search is in it.
#[cfg(feature = "data-path")]
fn search_barrier(
    bench: Option<&crate::exec::bench_ack::BenchAck>,
    replayed: Option<&std::sync::atomic::AtomicBool>,
) -> Result<(), nv_stx_errors::ErrorCode> {
    use nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE;
    let replay_pending = replayed.is_some_and(|r| !r.load(std::sync::atomic::Ordering::Acquire))
        || bench.is_some_and(crate::exec::bench_ack::BenchAck::replay_pending);
    if replay_pending {
        tracing::warn!(
            "OPTION (A): a broker search before the start's crash replay finished; refused as unavailable"
        );
        return Err(MD_AUTHORITY_UNAVAILABLE);
    }
    if let Some(b) = bench
        && !b.settled_before(b.floor_epoch(), SEARCH_BARRIER)
    {
        tracing::warn!(
            "BENCH CEILING: a broker search waited out the read barrier; refused as unavailable"
        );
        return Err(MD_AUTHORITY_UNAVAILABLE);
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod search_cp018_tests;

#[cfg(test)]
mod gc_coordinator_tests {
    use nv_stx_cp_019_tikv_metadata::gc_safepoint::{BrokerLease, GcConfig};
    use nv_stx_metadata::authority::MAX_SNAPSHOT_HOLD;

    /// S6.29-P2 DENY: a process whose authority holds no MVCC broker lease (a one-shot tool's) runs no coordinator;
    /// ALLOW: one that holds a lease (every product and bed start) runs one, as that lease's broker instance.
    #[test]
    fn s629_p2_a_coordinator_runs_exactly_when_the_authority_holds_a_broker_lease() {
        assert!(super::gc_coordinator(None).is_none());
        let lease = BrokerLease::new(GcConfig::default()).expect("the seam's defaults are valid");
        assert!(super::gc_coordinator(Some(&lease)).is_some());
    }

    /// S6.29-P2 (nv-stx5's Q4 condition): the product's timings are the bed's (`GcConfig::default`) and keep the
    /// hold bound: `min_mvcc_history` above every snapshot hold (OD-MD-35) and at least `broker_ttl + grace + one
    /// renewal`, so a live reader whose renewal is late is never overtaken by the safe point.
    #[test]
    fn s629_p2_the_product_gc_timings_never_overtake_a_late_renewing_reader() {
        let c = GcConfig::default();
        assert!(c.check().is_ok());
        assert!(c.min_mvcc_history > MAX_SNAPSHOT_HOLD);
        assert!(c.min_mvcc_history >= c.broker_ttl + c.grace + c.broker_renew_every);
    }
}
