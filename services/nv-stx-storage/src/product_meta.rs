//! S1.23 P5b: the product C2 META host. CP-019's LB adapter over the signed metadata catalog (P6, [`ProductStandIns`])
//! and the meta-plane TiKV client (P5a, `nv_stx_identity::meta_identity`), in every build that links CP-019 (`default`,
//! `generic`). The bed's host (`meta_host`, `bed-config-source` only) is untouched; both serve C2 through
//! `crate::meta_serve::MetaHost` (S1.23 P3b).
//!
//! [`identity`] is the identity half, with no network and no system clock (the caller passes the start's synchronised
//! time, SEAM-06 OD-LK-25 widened to start-up identity checks), step 6 of `crate::product_start::check`:
//! 1. storage's product identity, the `ServiceIdentity` the start's step 2 already loaded (one identity for the
//!    acceptor and this host, #1845 review MED-2);
//! 2. the meta-plane credential from `identity.store.metadata_trust_bundle`, `metadata_cert_chain` and `metadata_key`,
//!    checked against that bundle's `meta` plane (`meta_identity::load`: the CA file is exactly the meta plane, the leaf
//!    verifies to it, names this node and `storage/q/cp-019`, and the key is the leaf's, private to storage's uid);
//! 3. the stand-ins, loaded once by the start (its step 5): `[metadata] catalog` verified under the same bundle's root
//!    pin at its durable floor ([`crate::catalog_source::stand_ins`]); no catalog, or a refused one, is
//!    [`ProductStandIns::None`]: every port is then empty, so the adapter's acceptance rule refuses each call first with
//!    its uniform `AUZ_SERVICE_NOT_ASSIGNED`, before any snapshot (OD-MD-36 C1; no fallback).
//!
//! Any refusal of 2 builds no host (78). [`build`] takes the identity and the stand-ins, re-runs step 2 immediately
//! before the dial (#1845 review MED-3: the CA file CP-019 reads by path cannot have gained a CA since the check; a
//! refusal there is 78), and adds the PD connection over mutual TLS whose CA is that meta plane, never the service plane
//! (70 on a failure, as the bed's host). [`serve`] wraps the adapter as the acceptor's META host and starts the MVCC
//! broker lease keeper beside it (nv-stx6's note on #1845: without it every snapshot stalls once the lease lapses).
//!
//! P3b-2 S3: the adapter's ring and clock ports. The rings are the start's P9 delivery ([`crate::product_rings`]:
//! `s3-credential-seal` opens credential secrets, `cp019-token-root` seals and opens plan, list and search tokens). The
//! clock is [`SyncedUpper`] (XO ruling R-A, 10 November 2026): the synchronised kernel clock's upper bound, `None`
//! (every check refuses `AUZ_TIME_UNTRUSTED`) when unsynchronised or its error is over 5 s. The adapter reads its clock
//! only for credential validity (`derive`) and token expiry (`ResolveRead`, LIST, search); retention, leases, Object
//! Lock and writer locks never see it and stay fail-closed in a product build (`crate::stamp`).
//!
//! S4.21 5a: the product adapter serves C2 `AppendMeterCheckpoint` (method 7, META feature bit 14): [`build`] wires
//! [`meter_ports`], storage's [`StorageMeterLog`] over the one shared authority and CP-019's [`RecordAcceptance`] over
//! the same store, whose snapshot of the ServiceAssignment `0x0E` and TelemetryAssignment `0x11` records a task
//! refreshes every [`REFRESH_EVERY`] ([`spawn_assignment_refresh`]). With no record, or no current snapshot, every
//! append is refused (`BIL_EVIDENCE_REJECTED`); the lb sends none unless its `metering.append` is on (default off).
//!
//! S4.21 5b-2: the same ports serve C2 `OwnMeterProducer` (method 15): an lb whose node holds an ACTIVE ingress row
//! learns its `LbRelay` producer, which the storage kernel mints and CP-019 records in the cluster's TelemetryAssignment
//! record on the lb's first ask ([`meter_ports`]).
//!
//! S4.21 5b-1: with a signed catalog, [`build`] also spawns CP-019's `ensure_ingress_assignments` over the catalog's
//! `assignments[]` ([`spawn_ingress_assignments`]): each lb row becomes an ACTIVE `ingress` ServiceAssignment row, with
//! no operator step, retried with backoff (1 s doubling to 30 s) until one run succeeds. The start never waits for it;
//! until it lands the reader refuses those lbs' appends (fail closed). Without a catalog nothing is written.
// SEAM-03 INV-MD-61 OD-MD-36: the product host's stand-ins are the signed catalog or none, never a bed source

use std::sync::Arc;
use std::time::Duration;

use nv_stx_auth::s3cred::Clock;
use nv_stx_cp_019_tikv_metadata::assign_cache::{REFRESH_EVERY, RecordAcceptance};
use nv_stx_cp_019_tikv_metadata::authority::TikvAuthority;
use nv_stx_cp_019_tikv_metadata::catalog::ProductStandIns;
use nv_stx_cp_019_tikv_metadata::client::{MetaCaBundle, MetaLink, MetaTls};
use nv_stx_cp_019_tikv_metadata::gc_safepoint::{BrokerLease, GcConfig};
use nv_stx_cp_019_tikv_metadata::infra_assign::{
    AssignmentStore, EnsureSummary, ensure_ingress_assignments,
};
use nv_stx_cp_019_tikv_metadata::lb_adapter::{
    AdapterPorts, LbAdapter, MeterPorts, ProducerRegistry, RecordProducers,
};
use nv_stx_identity::meta_identity::{self, MetaIdentity, MetaIdentitySource};
use nv_stx_identity::service_identity::ServiceIdentity;
use nv_stx_metadata::authority::MetadataAuthority;
use nv_stx_types::id::{ClusterId, NodeId};
use nv_stx_types::{NamespaceScope, ServiceRole};

use crate::config::{MetaStore, StorageConfig};
use crate::meta_serve::{MetaHost, SharedAuthority};
use crate::meter_log::{StorageMeterLog, StorageProducerIssuer};
use crate::product_rings::{ProductRings, SharedRings};
use crate::stamp::ReadKernelClock;

/// The longest the build waits for CP-019's PD connection (the bed host's bound); also the bound of the start's one-sync
/// versioning read (P3b-2 S6, `serve::product_prestart`).
pub(crate) const PD_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// CP-019's per-request TiKV timeout (the bed host's).
const TIKV_REQUEST_TIMEOUT: Duration = Duration::from_secs(2);

/// Why no product META host was built, with the exit class the start maps it to.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ProductRefused {
    /// The identity or the meta-plane credential refuses (SEAM-19 exit 78, never restarted).
    Config(String),
    /// PD could not be reached or answered wrongly (exit 70).
    Internal(String),
}

impl core::fmt::Display for ProductRefused {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Config(s) | Self::Internal(s) => f.write_str(s),
        }
    }
}

/// R-A (XO ruling, 10 November 2026, under SEAM-14 OD-AUZ-05 and SEAM-06 OD-LK-25 widened): the product adapter's
/// trusted time, the synchronised kernel clock's upper bound (reading point plus maximum error), `None` when the kernel
/// calls the clock unsynchronised, its error is over [`crate::product_start::SYNC_MAX_ERROR_US`] or the read fails, so
/// every check then refuses `AUZ_TIME_UNTRUSTED`. Never the system clock. The upper bound refuses an expiry up to the
/// error early, never late; a token issued on it lives at most 5 s longer.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SyncedUpper {
    read: ReadKernelClock,
}

impl SyncedUpper {
    /// The product's: the real kernel clock.
    pub(crate) const PRODUCT: Self = Self {
        read: nv_stx_kernel_clock::read,
    };

    /// Over `read` (a test injects a reading).
    #[cfg(test)]
    pub(crate) const fn new(read: ReadKernelClock) -> Self {
        Self { read }
    }
}

impl Clock for SyncedUpper {
    fn now_ms(&self) -> Option<u64> {
        // SEAM-14 OD-AUZ-05: credential validity and token expiry only (R-A); one read, gated as the start is
        crate::product_start::upper_bound_ms((self.read)())
    }
}

/// The product adapter over store `P`: the catalog fills the endpoint, assignment, guard and holder ports; the one
/// shared ring delivery ([`SharedRings`], P3b-2 S5) the opener and token-root ports.
pub(crate) type ProductAdapter<P> = LbAdapter<
    ProductStandIns,
    ProductStandIns,
    P,
    ProductStandIns,
    SharedRings,
    SyncedUpper,
    SharedRings,
    ProductStandIns,
>;

/// The product adapter of `stand_ins` over `store`, sealing for `cluster` with `rings`, on `clock` (R-A: the adapter's
/// clock reads only credential validity and token expiry). P3b-2 S5: `rings` is the start's one delivery, which the
/// product exec server shares (never a second copy of the key bytes).
pub(crate) fn adapter<P>(
    stand_ins: ProductStandIns,
    store: P,
    cluster: ClusterId,
    rings: Arc<ProductRings>,
    clock: SyncedUpper,
) -> ProductAdapter<P> {
    let rings = SharedRings(rings);
    LbAdapter::new(AdapterPorts {
        endpoints: stand_ins.clone(),
        assignments: stand_ins.clone(),
        store,
        guards: stand_ins.clone(),
        opener: rings.clone(),
        clock,
        ring: rings,
        holders: stand_ins,
        cluster,
    })
}

/// S4.21 5a: the product meter ports. Storage's [`StorageMeterLog`] runs each accepted append against `authority`;
/// `accept`, CP-019's cache of the assignment records, supplies the acceptance facts. No stand-in and no
/// `test-doubles` type is on this path.
///
/// S4.21 5b-2: and C2 `OwnMeterProducer` (method 15): CP-019's [`RecordProducers`] over the same `authority` (its
/// TelemetryAssignment `0x11` records) with storage's kernel minting the lb's `ProducerId` and the cluster record's
/// `ShardId` ([`StorageProducerIssuer`]), so a product lb learns its producer with no operator step.
pub(crate) fn meter_ports<A, S>(authority: Arc<A>, accept: Arc<RecordAcceptance<S>>) -> MeterPorts
where
    A: MetadataAuthority + AssignmentStore + Send + Sync + 'static,
    S: AssignmentStore + 'static,
{
    let producers: Arc<dyn ProducerRegistry> = Arc::new(RecordProducers::new(
        Arc::clone(&authority),
        Arc::new(StorageProducerIssuer),
    ));
    MeterPorts {
        log: Arc::new(StorageMeterLog::new(authority)),
        accept,
        producers: Some(producers),
    }
}

/// S4.21 5a: the assignment cache's refresh on `rt`, one load every [`REFRESH_EVERY`] for the life of the process. A
/// failed load is logged by `refresh` and leaves the cache empty until the next one succeeds (fail closed); a snapshot
/// that stops being refreshed stops answering at its age bound.
fn spawn_assignment_refresh<S: AssignmentStore + 'static>(
    accept: Arc<RecordAcceptance<S>>,
    rt: &tokio::runtime::Handle,
) {
    rt.spawn(async move {
        loop {
            // SEAM-03 INV-MD-19: a failure is never an empty answer; the cache answers nothing until a load succeeds
            let _ = accept.refresh().await;
            tokio::time::sleep(REFRESH_EVERY).await;
        }
    });
}

/// S4.21 5b-1: the first wait after a failed [`ensure_ingress_assignments`] run, doubled per failure up to
/// [`ENSURE_BACKOFF_CAP`].
const ENSURE_BACKOFF_FIRST: Duration = Duration::from_secs(1);
/// The longest wait between two [`ensure_ingress_assignments`] runs.
const ENSURE_BACKOFF_CAP: Duration = Duration::from_secs(30);

/// S4.21 5b-1: the signed catalog's `assignments[]` rows (`None` without a catalog: nothing is written).
fn catalog_assignments(stand_ins: &ProductStandIns) -> Option<Vec<(NodeId, NamespaceScope)>> {
    match stand_ins {
        ProductStandIns::None => None,
        ProductStandIns::Catalog(c) => Some(c.assignments().to_vec()),
    }
}

/// S4.21 5b-1: runs [`ensure_ingress_assignments`] over `rows` until one run succeeds, waiting
/// [`ENSURE_BACKOFF_FIRST`] after the first failure and doubling up to [`ENSURE_BACKOFF_CAP`]. Each failure is logged
/// with its code and attempt (no key bytes), the success with its counts.
pub(crate) async fn ensure_until_written<S: AssignmentStore + ?Sized>(
    store: &S,
    rows: &[(NodeId, NamespaceScope)],
) -> EnsureSummary {
    let mut wait = ENSURE_BACKOFF_FIRST;
    let mut attempt: u32 = 1;
    loop {
        match ensure_ingress_assignments(store, rows).await {
            Ok(s) => {
                tracing::info!(
                    written = s.written,
                    unchanged = s.unchanged,
                    attempt,
                    "storage: the catalog's ingress assignments are ACTIVE ServiceAssignment rows"
                );
                return s;
            }
            Err(e) => {
                // SEAM-03 INV-MD-19: a failed run writes no guess; the reader refuses the lbs' appends until one succeeds
                tracing::warn!(
                    code = %e.code(),
                    attempt,
                    retry_in_ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX),
                    "storage: the catalog's ingress assignments are not written yet"
                );
                tokio::time::sleep(wait).await;
                wait = wait.saturating_mul(2).min(ENSURE_BACKOFF_CAP);
                attempt = attempt.saturating_add(1);
            }
        }
    }
}

/// S4.21 5b-1: [`ensure_until_written`] over `store` on `rt`, once per process start; the start does not wait for it.
fn spawn_ingress_assignments<S: AssignmentStore + 'static>(
    store: Arc<S>,
    rows: Vec<(NodeId, NamespaceScope)>,
    rt: &tokio::runtime::Handle,
) {
    rt.spawn(async move {
        let _ = ensure_until_written(&*store, &rows).await;
    });
}

/// The identity half's result: storage's product identity, its checked meta-plane credential and the bundle's cluster.
/// The start loads the catalog once from `service.bundle()` (step 5, [`crate::catalog_source::stand_ins`]) and hands
/// the one [`ProductStandIns`] value to [`build`] and to the pool registration (P7b): never a second load.
#[derive(Debug)]
pub(crate) struct ProductIdentity {
    pub(crate) service: ServiceIdentity,
    pub(crate) meta: MetaIdentity,
    pub(crate) cluster: ClusterId,
    /// The meta-plane credential's paths, for [`build`]'s re-check before the dial (MED-3).
    source: MetaIdentitySource,
    /// The synchronised time step 2 was checked at, which the re-check reads again (no second clock read).
    checked_at_ms: u64,
}

/// The identity half (module docs, steps 1-2) over the start's already-verified `service` identity, at the start's
/// synchronised time `now_ms`.
///
/// # Errors
/// [`ProductRefused::Config`] naming the `identity.store` key that refuses.
pub(crate) fn identity(
    service: ServiceIdentity,
    meta: &MetaStore,
    now_ms: u64,
) -> Result<ProductIdentity, ProductRefused> {
    let source = MetaIdentitySource {
        ca: meta.ca.clone(),
        cert_chain: meta.cert_chain.clone(),
        key: meta.key.clone(),
    };
    let m = load_meta(&source, &service, now_ms)?;
    let cluster = ClusterId::from_bytes(service.bundle().cluster_id()).map_err(|_| {
        ProductRefused::Config("identity.store.trust_bundle: the cluster ID is all zero".to_owned())
    })?;
    Ok(ProductIdentity {
        service,
        meta: m,
        cluster,
        source,
        checked_at_ms: now_ms,
    })
}

/// Step 2: the meta-plane credential against `service`'s bundle at `now_ms`.
fn load_meta(
    source: &MetaIdentitySource,
    service: &ServiceIdentity,
    now_ms: u64,
) -> Result<MetaIdentity, ProductRefused> {
    // SEAM-13 INV-ID-25: the meta-plane credential is checked against the same bundle's meta plane, never the svc plane
    meta_identity::load(source, service, ServiceRole::Storage, now_ms).map_err(|e| {
        ProductRefused::Config(format!(
            "identity.store.metadata ({}): {} ({})",
            e.input,
            e.reason,
            e.code.as_str()
        ))
    })
}

/// S4.15 MV-c: the working-key source CP-019's metadata-value sealer leases from, and the CLOCK_BOOTTIME clock its
/// lease deadlines are read on.
pub(crate) type ValueKeys = (
    Arc<dyn nv_stx_kms_client::working::WorkingKeySource>,
    Arc<dyn nv_stx_locks::MonotonicClock + Send + Sync>,
);

/// The product META host of `cfg` (module docs) for identity `id` over `stand_ins` (step 3, loaded once by the
/// caller) with the start's delivered `rings`: CP-019's PD connection on the meta plane, then the adapter on the
/// kernel clock's upper bound ([`SyncedUpper::PRODUCT`], R-A). P3b-2 S5: the adapter's store is the one
/// [`SharedAuthority`] (one `TikvAuthority`, one PD client, one MVCC broker lease) the product exec server also
/// reads and publishes through (`adapter.ports().store`).
///
/// # Errors
/// [`ProductRefused::Internal`] when PD cannot be reached in time or its metadata layout is not the one served.
pub(crate) async fn build(
    cfg: &StorageConfig,
    id: &ProductIdentity,
    stand_ins: ProductStandIns,
    rings: Arc<ProductRings>,
    value_keys: Option<ValueKeys>,
) -> Result<ProductAdapter<SharedAuthority>, ProductRefused> {
    let mut authority = connect(cfg, id).await?;
    // S4.15 MV-c (SEAM-03 §3.22): with a key provider, CP-019 seals the values of a namespace that selected sealing
    // and opens sealed values; without one, an unselected namespace is unchanged and never calls a key source
    // (SEAM-15 INV-KEY-01), and a sealed one is refused, never read or written as plaintext
    if let Some((keys, clock)) = value_keys {
        authority = authority.with_value_keys(keys, clock).map_err(|e| {
            ProductRefused::Internal(format!("metadata-value sealer: {}", e.code()))
        })?;
    }
    // OQ-D0-17 (B) slice 1: the broker's meta-health read, over CP-019's own PD endpoints and link
    let meta_health = authority.meta_health_reader();
    let authority = Arc::new(authority);
    tracing::info!(
        catalog = matches!(stand_ins, ProductStandIns::Catalog(_)),
        "product C2 META host built over the signed metadata catalog"
    );
    // S4.21 5a: the meter acceptance reads the assignment records through the same authority, refreshed beside the host
    let accept = Arc::new(RecordAcceptance::new(Arc::clone(&authority)));
    spawn_assignment_refresh(Arc::clone(&accept), &tokio::runtime::Handle::current());
    // S4.21 5b-1: the catalog's assignments[] as ACTIVE ingress rows, written beside the host; start does not wait
    if let Some(rows) = catalog_assignments(&stand_ins) {
        spawn_ingress_assignments(
            Arc::clone(&authority),
            rows,
            &tokio::runtime::Handle::current(),
        );
    }
    // R-A: the one place the upper-bound clock is handed out, to the adapter's credential and token checks only.
    // P3b-2 S5: one TikvAuthority for META and exec (SEAM-03: one broker instance, one MVCC lease)
    let built = adapter(
        stand_ins,
        SharedAuthority(Arc::clone(&authority)),
        id.cluster,
        rings,
        SyncedUpper::PRODUCT,
    )
    .with_meter(meter_ports(authority, accept));
    Ok(match meta_health {
        Some(r) => built.with_meta_health(Arc::new(r)),
        None => built,
    })
}

/// What the product start sets on its connected authority ([`settle`]); the test double records it.
pub(crate) trait StartSettings: Sized {
    /// SEAM-03 §3.14: the broker's MVCC lease.
    fn with_gc_lease(self, lease: Arc<BrokerLease>) -> Self;
    /// SEAM-06 §3.15: the node this authority certifies TimeFrontier and NodeTimeStatus writes as.
    fn with_time_writer(self, node: &NodeId) -> Self;
}

impl StartSettings for TikvAuthority {
    fn with_gc_lease(self, lease: Arc<BrokerLease>) -> Self {
        TikvAuthority::with_gc_lease(self, lease)
    }
    fn with_time_writer(self, node: &NodeId) -> Self {
        TikvAuthority::with_time_writer(self, node)
    }
}

/// The product start's settings on `authority`, as the bed's (`meta_host`): the MVCC `lease`, and the time writer
/// node of storage's verified identity `id`, set once here and never per call (nv-stx's SEAM-03 ruling (b)
/// condition 3). Without the writer CP-019 refuses every frontier CAS with `MD_SCOPE_VIOLATION`, so the TimeFrontier
/// is never persisted and nothing raises the rollback floor across restarts.
pub(crate) fn settle<A: StartSettings>(
    authority: A,
    lease: Arc<BrokerLease>,
    id: &ProductIdentity,
) -> A {
    authority
        .with_gc_lease(lease)
        .with_time_writer(&id.service.node_id())
}

/// The product META host's store alone, for identity `id`: the meta-plane credential re-checked, CP-019's PD
/// connection, the metadata layout check and a registered MVCC broker lease, with no adapter, ring or keeper. The
/// start builds the adapter over it ([`build`]); the one-shot `check-front` and `read-latch` (S1.23 P6) read the
/// first-tenant latch through it and exit, so they need neither the start's rings nor a lease keeper.
///
/// # Errors
/// [`build`]'s.
pub(crate) async fn connect(
    cfg: &StorageConfig,
    id: &ProductIdentity,
) -> Result<TikvAuthority, ProductRefused> {
    // #1845 review MED-3 (option: re-run the check): CP-019 reads the CA, chain and key by path when it dials, so the
    // meta-plane credential is checked again immediately before, at the start's time; a CA file that gained a CA (or
    // any other change step 2 would refuse) since the check refuses the start (78), never a dial
    load_meta(&id.source, &id.service, id.checked_at_ms)?;
    let s = &id.meta;
    // F (operator ruling q40): plaintext only when every PD endpoint is loopback (checked at parse and by CP-019)
    let link = if cfg.tikv_loopback_plaintext {
        MetaLink::LoopbackPlaintext
    } else {
        // SEAM-13 INV-ID-25: the PD/TiKV CA is the meta-plane file meta_identity checked, never the service plane
        MetaLink::Mtls(MetaTls {
            ca: MetaCaBundle::from_meta_plane_pem(s.ca().to_path_buf()),
            cert: s.cert_chain().to_path_buf(),
            key: s.key().to_path_buf(),
        })
    };
    let endpoints = cfg.pd_endpoints.iter().map(ToString::to_string).collect();
    let authority = match tokio::time::timeout(
        PD_CONNECT_TIMEOUT,
        TikvAuthority::connect(
            endpoints,
            &link,
            TIKV_REQUEST_TIMEOUT,
            cfg.tikv_connections_per_store,
        ),
    )
    .await
    {
        Ok(Ok(a)) => a,
        Ok(Err(e)) => {
            return Err(ProductRefused::Internal(format!(
                "metadata.pd_endpoints: the meta-plane connection is refused ({})",
                e.code()
            )));
        }
        Err(_) => {
            return Err(ProductRefused::Internal(format!(
                "metadata.pd_endpoints: no meta-plane connection within {} s",
                PD_CONNECT_TIMEOUT.as_secs()
            )));
        }
    };
    // D37 key layout K-1: never serve a store of another metadata layout. S6.28 step 2: layout 4 (heads in their object
    // group) with `object_meta_head_in_group`, off by default
    let want = if cfg.object_meta_head_in_group {
        nv_stx_cp_019_tikv_metadata::head_place::Placement::HEADS_GROUPED
    } else {
        nv_stx_cp_019_tikv_metadata::head_place::Placement::PLAIN
    };
    match tokio::time::timeout(PD_CONNECT_TIMEOUT, authority.check_metadata_layout_as(want)).await {
        Ok(Ok(g)) => tracing::info!(
            ?g,
            key = crate::config::OBJECT_META_HEAD_IN_GROUP_KEY,
            on = cfg.object_meta_head_in_group,
            "storage: metadata layout {}",
            want.layout()
        ),
        Ok(Err(r)) => return Err(ProductRefused::Internal(r.to_string())),
        Err(_) => {
            return Err(ProductRefused::Internal(format!(
                "metadata layout: no answer within {} s",
                PD_CONNECT_TIMEOUT.as_secs()
            )));
        }
    }
    // SEAM-03 INV-MD-21: this broker's MVCC lease is registered before any snapshot, as on the bed; while it is not
    // current no snapshot starts (fail closed). Its keeper runs beside the host ([`serve`])
    let lease = BrokerLease::new(GcConfig::default()).map_err(|e| {
        ProductRefused::Internal(format!("MVCC lease: no instance id ({})", e.code()))
    })?;
    let authority = settle(authority, lease, id);
    match tokio::time::timeout(PD_CONNECT_TIMEOUT, authority.renew_gc_lease()).await {
        Ok(Some(Ok(_))) => {}
        Ok(Some(Err(e))) => tracing::error!(
            code = %e.code(),
            "storage: MVCC broker lease not registered; metadata requests wait for the lease keeper"
        ),
        Ok(None) | Err(_) => tracing::error!(
            "storage: MVCC broker lease not registered in time; metadata requests wait for the lease keeper"
        ),
    }
    Ok(authority)
}

/// The product META host the acceptor serves C2 through.
pub(crate) type ProductMetaHost = MetaHost<
    ProductStandIns,
    ProductStandIns,
    SharedAuthority,
    ProductStandIns,
    SharedRings,
    SyncedUpper,
    SharedRings,
    ProductStandIns,
>;

/// The acceptor's META host over `adapter` on `rt` (the process runtime), with the MVCC broker lease keeper started
/// beside it: one renewal every `GcConfig::broker_renew_every` for the life of the process. A renewal that fails leaves
/// the lease to lapse at its own bound, after which the authority refuses new snapshots (fail closed, SEAM-03 INV-MD-21).
/// P3b-2 S5: the process's only MVCC lease keeper; the product exec server shares the authority and starts none.
/// S6.29-P2 (closes XO residual R-GC): the GC coordinator ([`crate::meta_serve::spawn_gc_coordinator`], the bed's own)
/// starts beside the keeper, over the same lease, so product MVCC history is collected below the safe point.
/// S1.17: the host admits the CP-018 release `cfg` names (`authz.cp018_provider`) exactly as the bed's host does
/// (`MetaHost::with_configured_cp018`); none configured admits nothing.
pub(crate) fn serve(
    adapter: ProductAdapter<SharedAuthority>,
    cfg: &StorageConfig,
    rt: tokio::runtime::Handle,
) -> Arc<ProductMetaHost> {
    let membership = crate::meta_serve::membership_read(Arc::clone(&adapter.ports().store.0));
    let host = MetaHost::from_adapter(adapter, rt);
    // SEAM-14 INV-AUZ-62: only the configured CP-018 release decides a namespace that selects it; any other selection,
    // or none configured, stays 503
    #[cfg(feature = "provider-cp-018")]
    let host = host.with_configured_cp018(cfg);
    #[cfg(not(feature = "provider-cp-018"))]
    let _ = cfg;
    // S6.23 L1: the product lb routes by the ClusterMembership record it reads through this host (C2 method 14), from
    // the same authority the adapter reads
    host.set_membership(membership);
    let host = Arc::new(host);
    spawn_lease_keeper(Arc::clone(&host));
    crate::meta_serve::spawn_gc_coordinator(host.adapter.ports().store.clone(), host.rt.clone());
    host
}

/// SEAM-03 §3.14: the broker lease keeper of the product host (the bed's is `exec::serve`'s `spawn_gc` keeper; the GC
/// coordinator that advances the safe point is started beside it by [`serve`], S6.29-P2).
fn spawn_lease_keeper(host: Arc<ProductMetaHost>) {
    let every = GcConfig::default().broker_renew_every;
    if host.adapter.ports().store.authority().gc_lease().is_none() {
        return;
    }
    // SEAM-03 INV-MD-24: (§3.14; nv-stx6's condition (b) on P3b-2 S5) a keeper that dies never holds the safe point
    // back for long. It renews every 5 s (`broker_renew_every`) a lease whose TTL is `GcConfig::default().broker_ttl` =
    // 30 s (providers/cp-019-tikv-metadata/src/gc_safepoint.rs:114); each renewal writes `expires_at = renewal TSO +
    // TTL` (gc_safepoint.rs:498). With no renewal, this holder stops starting transactions TTL - 10 s after its last
    // one (`holder_stop`, gc_safepoint.rs:158), and any GC coordinator fences the lease once its TSO is past
    // `expires_at + grace` (grace 10 s, gc_safepoint.rs:120; `fence`, gc_safepoint.rs:1010, its test at :1033) and
    // leaves it out of every later advancement (only Active and Expired rows count, gc_safepoint.rs:938). So a dead
    // keeper pins the safe point for at most TTL + grace + one coordinator cycle (60 s), never indefinitely; a fenced
    // lease is re-registered at a fresh id by the next renewal of a live keeper (`TikvAuthority::renew_gc_lease`)
    let spawned = std::thread::Builder::new()
        .name("nvstx-mvcc-lease".into())
        .spawn(move || {
            loop {
                std::thread::sleep(every);
                let renewed = host
                    .rt
                    .block_on(host.adapter.ports().store.authority().renew_gc_lease());
                if let Some(Err(e)) = renewed {
                    tracing::warn!(code = %e.code(), "storage: MVCC broker lease renewal failed");
                }
            }
        });
    if spawned.is_err() {
        tracing::error!(
            "storage: the MVCC lease thread did not start; metadata requests stop when the lease lapses"
        );
    }
}

#[cfg(test)]
mod tests;
