//! Q8: storage hosts CP-019's LB adapter and answers nv-stx-lb's C2 META calls (SEAM-03 OD-MD-29; the XO's Q1 (b)
//! ruling, C1-C5; SEAM-03 0.26 §3.16 skeleton item (e)). Only in a `bed-config-source` build,
//! and only when the configuration names `[metadata] bed_source` ([`crate::config::BED_SOURCE_KEY`]).
//!
//! [`build`] runs before READY, in this order, and any refusal stops the start:
//! 1. C2, the runtime gate: storage's service leaf (serverAuth, to `identity.files.trust_bundle`) and its meta-plane
//!    leaf (clientAuth, to `identity.files.metadata_trust_bundle`) are verified as SEAM-13 `VerifiedLeaf`s and must
//!    name one `dev-*` trust domain ([`verified_domain`]); a `prod` leaf or two domains refuse (78);
//! 2. CP-019's `BedConfigSource` loads the file for that domain, once; one [`SharedBedSource`] fills the six bed ports
//!    (78 on any refusal of the file);
//! 3. the private `identity.files.metadata_key` passes storage's own key-file rule on the descriptor (78);
//! 4. CP-019 connects to PD with mutual TLS whose CA is the meta-plane bundle ([`MetaCaBundle`], never the
//!    service-plane `trust_bundle`), within [`PD_CONNECT_TIMEOUT`]; a failure is 70 (a restart may fix it).
//!
//! [`build`] returns a [`BedMeta`]: the host, the one `TikvAuthority` shared as [`SharedAuthority`] (the adapter's
//! store and, D9 E2b, the GET engine's metadata), and the bed source whose pool rows storage opens after READY.
//!
//! The resulting [`MetaHost`] serves each validated META request as a task on the process runtime (D37: a session's
//! calls run concurrently, never one at a time on its thread), bounded by the envelope's budget and
//! [`MAX_META_CALL`]; a bound that runs out is
//! `ERR_DEADLINE_EXCEEDED` (status 23 through `meta_status_for`). Nothing here logs a body or any key material.
// SEAM-03 INV-MD-61 OD-MD-29: every bed stand-in here leaves with its owner's record or API (C4: never T1-100 evidence)

use std::future::Future;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use nv_stx_auth::s3cred::Clock;
use nv_stx_cp_019_tikv_metadata::authority::TikvAuthority;
use nv_stx_cp_019_tikv_metadata::bed_source::{
    BedConfigSource, BedHostClock, DevTrustDomain, SharedBedSource,
};
use nv_stx_cp_019_tikv_metadata::client::{MetaCaBundle, MetaLink, MetaTls};
use nv_stx_cp_019_tikv_metadata::gc_safepoint::{BrokerLease, GcConfig};
use nv_stx_cp_019_tikv_metadata::lb_adapter::exec_reads::{HeldScoped, HeldSnapshot};
use nv_stx_cp_019_tikv_metadata::lb_adapter::{
    AdapterPorts, EndpointDirectory, GuardStandIns, HolderDirectory, PolicyStateStore,
    ServiceAssignments,
};
use nv_stx_cp_019_tikv_metadata::read_lease::ReadLeases;
use nv_stx_cp_019_tikv_metadata::token_seal::TokenRootRing;
use nv_stx_errors::NvStxError;
use nv_stx_identity::cert::{self, CertificateDer, UnixTime};
use nv_stx_identity::names::{LeafUsage, VerifiedLeaf};
use nv_stx_metadata::authority::MetadataScope;
use nv_stx_object_io::pipeline::get::{HeldRead, SnapshotSource};

use crate::acceptor::{Identity, MetaAnchors, ServiceAnchors, read_identity_file};
use crate::config::{BED_SOURCE_KEY, StorageConfig};
use crate::meta_serve::MetaHost;

/// The longest the start waits for CP-019's PD connection.
pub(crate) const PD_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// CP-019's per-request TiKV timeout (inside [`MAX_META_CALL`]).
const TIKV_REQUEST_TIMEOUT: Duration = Duration::from_secs(2);
/// The largest PEM identity file read here (the acceptor's own bound).
const MAX_PEM: u64 = 64 * 1024;

/// Why no META host was built, with the exit class the start maps it to.
#[derive(Debug)]
pub(crate) enum HostRefused {
    /// The identity or the bed source refuses (SEAM-19 exit 78, never restarted).
    Config(String),
    /// PD could not be reached in time (exit 70).
    Internal(String),
}

impl core::fmt::Display for HostRefused {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            HostRefused::Config(s) | HostRefused::Internal(s) => f.write_str(s),
        }
    }
}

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
    /// bounded by [`crate::broker::CALL_BOUND`].
    fn serve_broker(&self, role: nv_stx_types::topology::ServiceRole, body: &[u8]) -> Vec<u8> {
        let bound = crate::broker::CALL_BOUND;
        let served = self.rt.block_on(async {
            tokio::time::timeout(bound, self.adapter.serve_broker(role, body)).await
        });
        served.unwrap_or_else(|_| {
            tracing::warn!(bound_ms = ?bound.as_millis(), "broker call ran out of its bound");
            crate::broker::deadline_refusal()
        })
    }
}

/// The one CP-019 `TikvAuthority` (one PD client) of a bed build, shared by the META host and the GET engine (D9 E2b
/// task 6). Storage's own type: it delegates `PolicyStateStore` for the adapter, and object-io's `SnapshotSource` for
/// the GET engine, the latter through `TikvAuthority`'s own `SnapshotSource` (the `MetadataAuthority` blanket), so the
/// fresh-timestamp rule stays in one place. It implements no `MetadataAuthority` itself, so the two impls never
/// overlap.
#[derive(Clone)]
pub(crate) struct SharedAuthority(Arc<TikvAuthority>);

impl SharedAuthority {
    /// The one `TikvAuthority`: D9-4's PUT arm publishes through it (`MdPublisher`), so a PUT's records are the ones
    /// the GET engine and the lb's `ResolveRead` read.
    pub(crate) fn authority(&self) -> &TikvAuthority {
        &self.0
    }
}

impl PolicyStateStore for SharedAuthority {
    type Snapshot = <TikvAuthority as PolicyStateStore>::Snapshot;

    fn snapshot(&self) -> impl Future<Output = Result<Self::Snapshot, NvStxError>> + Send {
        PolicyStateStore::snapshot(&*self.0)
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
/// resolve reads at the same timestamp: one TSO per GET for the view and the resolve, not two.
#[derive(Debug)]
pub(crate) struct HeldView(pub(crate) HeldSnapshot);

impl HeldRead for HeldView {
    type Snap = HeldScoped;

    fn scoped(self, scope: &MetadataScope) -> Result<Self::Snap, NvStxError> {
        self.0.into_scoped(scope)
    }
}

/// What [`build`] returns: the META host, the shared authority for the GET engine, and the bed source whose pool rows
/// are the registrations storage opens (SEAM-03 0.28 bed row; D9 E2b task 7).
pub(crate) struct BedMeta {
    pub(crate) host: Arc<BedMetaHost>,
    pub(crate) meta: SharedAuthority,
    pub(crate) source: SharedBedSource,
    /// Storage's own node from its verified admission decision: a pool row naming another node is never opened.
    pub(crate) own_node: [u8; 16],
    /// S6.19: where option (A) falls back to two-sync (applied to the process's `BenchAck` by the start).
    pub(crate) one_sync_fallback: OneSyncFallback,
}

/// S6.19 (automatic fallback, MASTER_PLAN §9.12.4 item 2): where option (A)'s one-sync cannot serve safely yet. Never a
/// refused start: the PUTs concerned take two-sync.
#[derive(Debug, Default)]
pub(crate) struct OneSyncFallback {
    /// Every PUT of the process takes two-sync, for this reason.
    pub(crate) process: Option<String>,
    /// The PUTs of these (versioned) buckets take two-sync.
    pub(crate) buckets: Vec<nv_stx_types::id::BucketId>,
}

impl OneSyncFallback {
    /// Applies the fallback to the process's `BenchAck`.
    pub(crate) fn apply(&self, ack: &crate::exec::bench_ack::BenchAck) {
        if let Some(why) = &self.process {
            ack.two_sync_process(why);
        }
        for b in &self.buckets {
            ack.two_sync_bucket(*b);
        }
    }
}

/// The host a bed build runs: one shared bed source in six ports, the shared real TiKV store, the bed host clock.
pub(crate) type BedMetaHost = MetaHost<
    SharedBedSource,
    SharedBedSource,
    SharedAuthority,
    SharedBedSource,
    SharedBedSource,
    BedHostClock,
    SharedBedSource,
    SharedBedSource,
>;

fn ders(certs: &[Vec<u8>]) -> Vec<CertificateDer<'_>> {
    certs
        .iter()
        .map(|c| CertificateDer::from(c.as_slice()))
        .collect()
}

/// C2: the node's development trust domain from its two verified leaves. The service leaf verifies (serverAuth) to the
/// service-plane anchors only and the meta-plane leaf (clientAuth) to the meta-plane anchors only; the two types keep
/// the bundles from crossing (SEAM-13 INV-ID-25). Both leaves go to `DevTrustDomain::from_verified`, so a `prod` leaf
/// or two domains refuse.
pub(crate) fn verified_domain(
    svc_chain: &[Vec<u8>],
    svc_anchors: &ServiceAnchors,
    meta_chain: &[Vec<u8>],
    meta_anchors: &MetaAnchors,
    now: UnixTime,
) -> Result<DevTrustDomain, HostRefused> {
    let refuse = |key: &str, why: &dyn core::fmt::Display| {
        HostRefused::Config(format!(
            "{key}: the bed source's trust-domain gate refuses: {why}"
        ))
    };
    let svc = VerifiedLeaf::verify(
        &ders(svc_chain),
        &ders(&svc_anchors.0),
        now,
        LeafUsage::ServerAuth,
    )
    .map_err(|c| refuse("identity.files.service_cert_chain", &c.as_str()))?;
    let meta = VerifiedLeaf::verify(
        &ders(meta_chain),
        &ders(&meta_anchors.0),
        now,
        LeafUsage::ClientAuth,
    )
    .map_err(|c| refuse("identity.files.metadata_cert_chain", &c.as_str()))?;
    // SEAM-03 OD-MD-29: C2, the bed source starts only for a node whose every verified leaf is in one dev-* domain
    DevTrustDomain::from_verified(&svc, Some(&meta)).map_err(|e| refuse(BED_SOURCE_KEY, &e.rule()))
}

/// Storage's meta-plane chain (DER, leaf first) from `identity.files.metadata_cert_chain`, under the public-file rules.
fn meta_chain(path: &Path) -> Result<Vec<Vec<u8>>, HostRefused> {
    const KEY: &str = "identity.files.metadata_cert_chain";
    let pem = read_identity_file(path, MAX_PEM, false, KEY)
        .map_err(|e| HostRefused::Config(e.to_string()))?;
    Ok(cert::pem_certificates(&pem)
        .map_err(|e| HostRefused::Config(format!("{KEY}: {e}")))?
        .into_iter()
        .map(|c| c.as_ref().to_vec())
        .collect())
}

/// The META host of this configuration (see the module note): `None` when `[metadata] bed_source` is absent.
pub(crate) async fn build(
    cfg: &StorageConfig,
    ident: &Identity,
) -> Result<Option<BedMeta>, HostRefused> {
    let Some(path) = cfg.bed_source.as_deref() else {
        return Ok(None);
    };
    let files = &cfg.identity;
    let (_, now) = crate::acceptor::bed_system_clock();
    let domain = verified_domain(
        ident.service_chain(),
        ident.service_anchors(),
        &meta_chain(&files.metadata_cert_chain)?,
        ident.meta_anchors(),
        now,
    )?;
    let source = BedConfigSource::load(path, &domain)
        .map_err(|e| HostRefused::Config(format!("{BED_SOURCE_KEY}: {} ({e})", e.rule())))?;
    // q90 Q3 (XO ruling under the operator's standing order, 10 November 2026; Rob may reverse): more than one storage
    // node no longer sends every PUT to two-sync; the exec host keeps this node's window rows and every read waits on
    // the other nodes' (`exec::bench_ack::cluster_window`)
    let mut one_sync_fallback = OneSyncFallback::default();
    if crate::exec::bench_ack::cluster_window(cfg.object_meta_one_sync, source.holder_count()) {
        tracing::info!(
            key = crate::config::OBJECT_META_ONE_SYNC_KEY,
            holders = source.holder_count(),
            "one-sync on a multi-node bed: every read waits on the other nodes' window rows"
        );
    }
    // S6.25 slice 1 replaces the interim's process-wide two-sync under writer-lock acquire (XO ruling, 9 November 2026)
    // with the locked keys only, on ONE storage node: a one-sync PUT reads its key's lock in its permit view
    // (`KeyLock`), and every lock transaction fences the key's answered PUTs first (`exec::serve::fenced_lock_txn`).
    // With more than one storage node the fence reaches only this node, so the whole process stays two-sync under
    // acquire until slice 2b; kept apart from the single-node rule above so that q90 (#1830) lifting that one keeps it
    if one_sync_fallback.process.is_none()
        && crate::exec::bench_ack::writer_lock_multi_node_fallback(
            cfg.object_meta_one_sync,
            cfg.writer_lock_acquire,
            source.holder_count(),
        )
    {
        one_sync_fallback.process = Some(format!(
            "{} on with {} storage nodes: a lock fences only its own node's answered PUTs until S6.25 slice 2b",
            crate::config::WRITER_LOCK_ACQUIRE_KEY,
            source.holder_count()
        ));
    }
    // the private meta-plane key passes storage's own owner and mode rule (`read_identity_file`, private) before
    // CP-019's TiKV client re-opens it by path
    drop(
        read_identity_file(
            &files.metadata_key,
            MAX_PEM,
            true,
            "identity.files.metadata_key",
        )
        .map_err(|e| HostRefused::Config(e.to_string()))?,
    );
    // SEAM-13 INV-ID-25: the PD/TiKV CA is the meta-plane bundle, never the service-plane trust bundle
    let tls = MetaTls {
        ca: MetaCaBundle::from_meta_plane_pem(files.metadata_trust_bundle.path().to_path_buf()),
        cert: files.metadata_cert_chain.clone(),
        key: files.metadata_key.clone(),
    };
    // F (operator ruling q40): no TLS only when every PD endpoint is loopback (checked at config parse, again by
    // CP-019, and the pinned client refuses a plaintext dial to any other address); mutual TLS otherwise
    let link = if cfg.tikv_loopback_plaintext {
        MetaLink::LoopbackPlaintext
    } else {
        MetaLink::Mtls(tls)
    };
    let endpoints = cfg.pd_endpoints.iter().map(ToString::to_string).collect();
    let store = match tokio::time::timeout(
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
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            return Err(HostRefused::Internal(format!(
                "metadata.pd_endpoints: the meta-plane connection is refused ({})",
                e.code()
            )));
        }
        Err(_) => {
            return Err(HostRefused::Internal(format!(
                "metadata.pd_endpoints: no meta-plane connection within {} s",
                PD_CONNECT_TIMEOUT.as_secs()
            )));
        }
    };
    // D37 key layout K-1: never serve a store of another metadata layout (no converter, no legacy reader); an empty
    // store records the served layout here (3 since D37 K2; a K1 store's 2 is refused)
    match tokio::time::timeout(PD_CONNECT_TIMEOUT, store.check_metadata_layout()).await {
        Ok(Ok(g)) => tracing::info!(
            ?g,
            "storage: metadata layout {}",
            nv_stx_metadata::records::deployment_gc::METADATA_LAYOUT_GROUPED
        ),
        Ok(Err(r)) => return Err(HostRefused::Internal(r.to_string())),
        Err(_) => {
            return Err(HostRefused::Internal(format!(
                "metadata layout: no answer within {} s",
                PD_CONNECT_TIMEOUT.as_secs()
            )));
        }
    }
    // SEAM-03 INV-MD-21: this broker instance's MVCC lease (§3.14, WP-D3-02 task 3), registered before any transaction; every
    // transaction and snapshot of the authority runs inside it, and `exec::serve` renews it and runs the coordinator
    let gc_lease = BrokerLease::new(GcConfig::default())
        .map_err(|e| HostRefused::Internal(format!("MVCC lease: no instance id ({})", e.code())))?;
    let store = store.with_gc_lease(gc_lease);
    match tokio::time::timeout(PD_CONNECT_TIMEOUT, store.renew_gc_lease()).await {
        Ok(Some(Ok(r))) => tracing::info!(?r, "storage: MVCC broker lease registered"),
        Ok(Some(Err(e))) => tracing::error!(
            code = %e.code(),
            "storage: MVCC broker lease not registered; metadata requests wait for the lease keeper"
        ),
        Ok(None) | Err(_) => tracing::error!(
            "storage: MVCC broker lease not registered in time; metadata requests wait for the lease keeper"
        ),
    }
    // option (A)'s versioning rule (XO, 9 November 2026): the crash replay calls a mark whose head holds a newer
    // generation superseded and does not publish it, which is right only for an unversioned bucket; S6.19 (automatic
    // fallback, §9.12.4 item 2): the PUTs of every versioned bucket of the namespaces this node serves take two-sync,
    // and when the versioning cannot be read every PUT of the process does (fail-safe, never a refused start)
    if cfg.object_meta_one_sync && one_sync_fallback.process.is_none() {
        let mut states = Vec::new();
        // every namespace the bed source lists, not the pool node's assignment rows: a bed's rows may name only the
        // lb's node, and the size-index bed run (hbed, 9 November 2026) showed that list empty, which would pass this
        // gate with no bucket read
        let namespaces = source.namespaces();
        for ns in &namespaces {
            match tokio::time::timeout(PD_CONNECT_TIMEOUT, store.bed_bucket_versioning(ns)).await {
                Ok(Ok(v)) => states.extend(v),
                Ok(Err(e)) => {
                    one_sync_fallback.process = Some(format!(
                        "the buckets' versioning could not be read ({})",
                        e.code()
                    ));
                    break;
                }
                Err(_) => {
                    one_sync_fallback.process = Some(format!(
                        "the buckets' versioning was not read within {} s",
                        PD_CONNECT_TIMEOUT.as_secs()
                    ));
                    break;
                }
            }
        }
        if one_sync_fallback.process.is_none() {
            match crate::exec::bench_ack::versioned_buckets(&states) {
                Some(v) => one_sync_fallback.buckets = v,
                None => {
                    one_sync_fallback.process =
                        Some("a bucket record's ID did not parse".to_owned());
                }
            }
        }
    }
    let shared = SharedBedSource::new(source);
    let cluster = shared.source().cluster();
    // S6 B1 (q40 B): the bed's read leases, unless `NVSTX_BED_READ_LEASES=0` turns them off (the A/B's other arm). The
    // writes of this authority revoke them in their commits either way (CP-019 `TikvTxn::apply`)
    let store = if std::env::var("NVSTX_BED_READ_LEASES").as_deref() == Ok("0") {
        tracing::warn!(
            "storage: read leases are OFF (NVSTX_BED_READ_LEASES=0): every GET reads TiKV"
        );
        store
    } else {
        let leases = ReadLeases::new().map_err(|e| {
            HostRefused::Internal(format!("read leases: no node identity ({})", e.code()))
        })?;
        store.with_read_leases(Arc::new(leases))
    };
    // one PD client: the adapter and the GET engine share it
    let meta = SharedAuthority(Arc::new(store));
    tracing::info!(
        trust_domain = domain.as_str(),
        "C2 META host built from the bed metadata source (bed build only)"
    );
    let host = Arc::new(MetaHost::new(
        AdapterPorts {
            endpoints: shared.clone(),
            assignments: shared.clone(),
            store: meta.clone(),
            guards: shared.clone(),
            opener: shared.clone(),
            clock: BedHostClock,
            ring: shared.clone(),
            holders: shared.clone(),
            cluster,
        },
        tokio::runtime::Handle::current(),
    ));
    Ok(Some(BedMeta {
        host,
        meta,
        source: shared,
        own_node: ident.node_id(),
        one_sync_fallback,
    }))
}

#[cfg(test)]
mod tests;
