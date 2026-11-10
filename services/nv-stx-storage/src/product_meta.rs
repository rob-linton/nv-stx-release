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
//! The adapter's other ports are honest absences until their owners deliver them: no `s3-credential-seal` ring
//! ([`NoCredentialRing`]: `LookupCredential` refuses, ring not held), no SEAM-06 trusted time ([`NoTrustedTime`]), and
//! no `cp019-token-root` ring (`()`: `ResolveRead` cannot seal).
// SEAM-03 INV-MD-61 OD-MD-36: the product host's stand-ins are the signed catalog or none, never a bed source

use std::sync::Arc;
use std::time::Duration;

use nv_stx_auth::s3cred::{AuthError, Clock, SECRET_LEN, SealedSecret, SecretOpener};
use nv_stx_cp_019_tikv_metadata::authority::TikvAuthority;
use nv_stx_cp_019_tikv_metadata::catalog::ProductStandIns;
use nv_stx_cp_019_tikv_metadata::client::{MetaCaBundle, MetaLink, MetaTls};
use nv_stx_cp_019_tikv_metadata::gc_safepoint::{BrokerLease, GcConfig};
use nv_stx_cp_019_tikv_metadata::lb_adapter::{AdapterPorts, LbAdapter};
use nv_stx_identity::meta_identity::{self, MetaIdentity, MetaIdentitySource};
use nv_stx_identity::service_identity::ServiceIdentity;
use nv_stx_types::id::{ClusterId, CredentialId};
use nv_stx_types::{NamespaceScope, ServiceRole};
use zeroize::Zeroizing;

use crate::config::{MetaStore, StorageConfig};
use crate::meta_serve::MetaHost;

/// The longest the build waits for CP-019's PD connection (the bed host's bound).
const PD_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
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

/// No `s3-credential-seal` ring is delivered to a product node yet (SEAM-13 §3.19): every `LookupCredential` refuses
/// as "ring not held", never a key.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct NoCredentialRing;

impl SecretOpener for NoCredentialRing {
    fn holds_ring(&self, _: NamespaceScope) -> bool {
        false
    }

    fn open(
        &self,
        _: NamespaceScope,
        _: CredentialId,
        _: &SealedSecret,
    ) -> Result<Zeroizing<[u8; SECRET_LEN]>, AuthError> {
        Err(AuthError::DependencyUnavailable)
    }
}

/// No SEAM-06 trusted time in a product build yet (OD-LK-25): every expiry check sees "unavailable", never the system
/// clock.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct NoTrustedTime;

impl Clock for NoTrustedTime {
    fn now_ms(&self) -> Option<u64> {
        None
    }
}

/// The product adapter over store `P`: the catalog fills the endpoint, assignment, guard and holder ports.
pub(crate) type ProductAdapter<P> = LbAdapter<
    ProductStandIns,
    ProductStandIns,
    P,
    ProductStandIns,
    NoCredentialRing,
    NoTrustedTime,
    (),
    ProductStandIns,
>;

/// The product adapter of `stand_ins` over `store`, sealing for `cluster`.
pub(crate) fn adapter<P>(
    stand_ins: ProductStandIns,
    store: P,
    cluster: ClusterId,
) -> ProductAdapter<P> {
    LbAdapter::new(AdapterPorts {
        endpoints: stand_ins.clone(),
        assignments: stand_ins.clone(),
        store,
        guards: stand_ins.clone(),
        opener: NoCredentialRing,
        clock: NoTrustedTime,
        ring: (),
        holders: stand_ins,
        cluster,
    })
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

/// The product META host of `cfg` (module docs) for identity `id` over `stand_ins` (step 3, loaded once by the
/// caller): CP-019's PD connection on the meta plane, then the adapter.
///
/// # Errors
/// [`ProductRefused::Internal`] when PD cannot be reached in time or its metadata layout is not the one served.
pub(crate) async fn build(
    cfg: &StorageConfig,
    id: &ProductIdentity,
    stand_ins: ProductStandIns,
) -> Result<ProductAdapter<TikvAuthority>, ProductRefused> {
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
    // D37 key layout K-1: never serve a store of another metadata layout
    match tokio::time::timeout(PD_CONNECT_TIMEOUT, authority.check_metadata_layout()).await {
        Ok(Ok(_)) => {}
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
    let authority = authority.with_gc_lease(lease);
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
    tracing::info!(
        catalog = matches!(stand_ins, ProductStandIns::Catalog(_)),
        "product C2 META host built over the signed metadata catalog"
    );
    Ok(adapter(stand_ins, authority, id.cluster))
}

/// The product META host the acceptor serves C2 through.
pub(crate) type ProductMetaHost = MetaHost<
    ProductStandIns,
    ProductStandIns,
    TikvAuthority,
    ProductStandIns,
    NoCredentialRing,
    NoTrustedTime,
    (),
    ProductStandIns,
>;

/// The acceptor's META host over `adapter` on `rt` (the process runtime), with the MVCC broker lease keeper started
/// beside it: one renewal every `GcConfig::broker_renew_every` for the life of the process. A renewal that fails leaves
/// the lease to lapse at its own bound, after which the authority refuses new snapshots (fail closed, SEAM-03 INV-MD-21).
pub(crate) fn serve(
    adapter: ProductAdapter<TikvAuthority>,
    rt: tokio::runtime::Handle,
) -> Arc<ProductMetaHost> {
    let host = Arc::new(MetaHost::from_adapter(adapter, rt));
    spawn_lease_keeper(Arc::clone(&host));
    host
}

/// SEAM-03 §3.14: the broker lease keeper of the product host (the bed's is `exec::serve`'s `spawn_gc` keeper; the GC
/// coordinator, which advances the safe point, does not run in a product build yet).
fn spawn_lease_keeper(host: Arc<ProductMetaHost>) {
    let every = GcConfig::default().broker_renew_every;
    if host.adapter.ports().store.gc_lease().is_none() {
        return;
    }
    let spawned = std::thread::Builder::new()
        .name("nvstx-mvcc-lease".into())
        .spawn(move || {
            loop {
                std::thread::sleep(every);
                let renewed = host
                    .rt
                    .block_on(host.adapter.ports().store.renew_gc_lease());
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
