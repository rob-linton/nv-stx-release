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
use nv_stx_cp_019_tikv_metadata::lb_adapter::{
    AdapterPorts, EndpointDirectory, GuardStandIns, HolderDirectory, LbAdapter, MeterPorts,
    PolicyStateStore, ServiceAssignments,
};
use nv_stx_cp_019_tikv_metadata::read_lease::ReadLeases;
use nv_stx_cp_019_tikv_metadata::token_seal::TokenRootRing;
use nv_stx_identity::cert::{self, CertificateDer, UnixTime};
use nv_stx_identity::names::{LeafUsage, VerifiedLeaf};

use crate::acceptor::{Identity, MetaAnchors, ServiceAnchors, read_identity_file};
use crate::config::{BED_SOURCE_KEY, StorageConfig};
use crate::meta_serve::{MetaHost, SharedAuthority};
use crate::meter_log::StorageMeterLog;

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
    /// bounded by [`crate::broker::CALL_BOUND`] (a version count by [`crate::broker::COUNT_CALL_BOUND`]).
    fn serve_broker(&self, role: nv_stx_types::topology::ServiceRole, body: &[u8]) -> Vec<u8> {
        let bound = crate::broker::bound_for(body);
        // S6.25 (q77): a search reads published heads, so it waits for every publication answered before it, as LIST
        // and ResolveRead do (BENCH CEILING ONLY; this thread is the connection's own, never a runtime worker)
        #[cfg(feature = "bed-config-source")]
        if let Err(code) = search_barrier(
            self.bench.get().map(|b| &**b),
            self.replayed.get().map(|r| &**r),
        ) {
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
#[cfg(feature = "bed-config-source")]
const SEARCH_BARRIER: Duration = Duration::from_millis(500);

/// S6.25 (q77): the gate of one broker search (`POST /v1/search`). Before the start's crash replay finished it is
/// refused with the retryable `MD_AUTHORITY_UNAVAILABLE` (the replay may still publish answered PUTs the search would
/// miss); then it waits for every background publication answered before it arrived, of any bucket (the request names
/// its bucket by name, which only CP-019 resolves), at most [`SEARCH_BARRIER`] (E4: never for PUTs answered after it),
/// and is refused the same way when that runs out. So an object a client was answered for before the search is in it.
#[cfg(feature = "bed-config-source")]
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

/// What [`build`] returns: the META host, the shared authority for the GET engine, and the bed source whose pool rows
/// are the registrations storage opens (SEAM-03 0.28 bed row; D9 E2b task 7).
pub(crate) struct BedMeta {
    pub(crate) host: Arc<BedMetaHost>,
    pub(crate) meta: SharedAuthority,
    pub(crate) source: SharedBedSource,
    /// Storage's own node from its verified admission decision: a pool row naming another node is never opened.
    pub(crate) own_node: [u8; 16],
    /// S6.19: where option (A) falls back to two-sync (applied to the process's `BenchAck` by the start).
    pub(crate) one_sync_fallback: crate::exec::bench_ack::OneSyncFallback,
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
/// S6.28 step 2: the head placement (metadata layout) a start asks for: heads in their object group with
/// `object_meta_head_in_group` (layout 4), else layout 3.
fn head_placement(cfg: &StorageConfig) -> nv_stx_cp_019_tikv_metadata::head_place::Placement {
    use nv_stx_cp_019_tikv_metadata::head_place::Placement;
    if cfg.object_meta_head_in_group {
        Placement::HEADS_GROUPED
    } else {
        Placement::PLAIN
    }
}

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
    // the other nodes' (`exec::bench_ack::cluster_window`); the rule is shared with a product start (P3b-2 S6), which
    // keeps no window and so still falls back
    let mut one_sync_fallback = crate::exec::bench_ack::OneSyncFallback::of_holders(
        cfg.object_meta_one_sync,
        source.holder_count(),
        "the bed source",
        true,
    );
    // S6.25 slices 1 and 2b replace the interim's process-wide two-sync under writer-lock acquire (XO ruling, 9 November
    // 2026) with the locked keys only, on any number of storage nodes: a one-sync PUT reads its key's lock in its permit
    // view (`KeyLock`), and every lock change fences the key's answered PUTs on this node, then drains the other nodes'
    // windows for the bucket and checks their rows inside its transaction (`exec::writer_lock::lock_change`)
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
    // store records the served layout here (3 since D37 K2; a K1 store's 2 is refused). S6.28 step 2: 4 (heads in their
    // object group) with `object_meta_head_in_group`; a store of the other one refuses the start
    let want = head_placement(cfg);
    match tokio::time::timeout(PD_CONNECT_TIMEOUT, store.check_metadata_layout_as(want)).await {
        Ok(Ok(g)) => tracing::info!(?g, "storage: metadata layout {}", want.layout()),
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
    // nv-stx's SEAM-03 ruling (b) condition 3: this authority certifies TimeFrontier writes as the node of storage's
    // verified identity, set once here and never per call
    let time_writer = nv_stx_types::id::NodeId::from_bytes(ident.node_id())
        .map_err(|_| HostRefused::Internal("time writer: no node identity".to_owned()))?;
    let store = store.with_time_writer(&time_writer);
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
    // every namespace the bed source lists, not the pool node's assignment rows: a bed's rows may name only the lb's
    // node, and the size-index bed run (hbed, 9 November 2026) showed that list empty, which would pass this gate with
    // no bucket read (S1.23 P3b-2 S6: the rule is shared with the product start, `bench_ack::catalog_fallback`)
    one_sync_fallback
        .read_versioning(
            cfg.object_meta_one_sync,
            &source.namespaces(),
            PD_CONNECT_TIMEOUT,
            |ns| {
                let store = &store;
                async move { store.bucket_versioning(&ns).await }
            },
        )
        .await;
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
    // S4.20 slice 1 (SEAM-03 owner's ruling Q3): the bed host serves AppendMeterCheckpoint, accepting by the bed
    // source's assignment and producer rows and appending through the one TikvAuthority; the product host
    // (`product_meta::meter_ports`, S4.21 5a) accepts by the ServiceAssignment and TelemetryAssignment records instead
    let adapter = LbAdapter::new(AdapterPorts {
        endpoints: shared.clone(),
        assignments: shared.clone(),
        store: meta.clone(),
        guards: shared.clone(),
        opener: shared.clone(),
        clock: BedHostClock,
        ring: shared.clone(),
        holders: shared.clone(),
        cluster,
    })
    .with_meter(MeterPorts {
        log: Arc::new(StorageMeterLog::new(meta.0.clone())),
        accept: Arc::new(shared.clone()),
        // S4.21 5b-2: the bed keeps its seeded producers, so it serves no OwnMeterProducer (ERR_FEATURE_DISABLED)
        producers: None,
    });
    let host = MetaHost::from_adapter(adapter, tokio::runtime::Handle::current());
    // S4.2: the broker's search decides a CP-018 namespace through the linked evaluator, for the configured release only
    // (S1.17: the product start's step is the same, `product_meta::serve`)
    #[cfg(feature = "provider-cp-018")]
    let host = host.with_configured_cp018(cfg);
    let host = Arc::new(host);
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

// S4.2: the broker search in a CP-018 namespace through `with_cp018` is `meta_serve/search_cp018_tests.rs` (S1.17: it
// runs in every build with CP-018 linked, a product build's too)
