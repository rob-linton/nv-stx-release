//! S1.23 P5b: the product C2 META host. CP-019's LB adapter over the signed metadata catalog (P6, [`ProductStandIns`])
//! and the meta-plane TiKV client (P5a, `nv_stx_identity::meta_identity`), in every build that links CP-019 (`default`,
//! `generic`). The bed's host (`meta_host`, `bed-config-source` only) is untouched.
//!
//! [`identity`] is the identity half, with no network and no system clock (the caller passes SEAM-06 trusted time):
//! 1. storage's product identity from `identity.store` (SEAM-13 §3.4, `service_identity::load`);
//! 2. the meta-plane credential from `identity.store.metadata_trust_bundle`, `metadata_cert_chain` and `metadata_key`,
//!    checked against that bundle's `meta` plane (`meta_identity::load`: the CA file is exactly the meta plane, the leaf
//!    verifies to it, names this node and `storage/q/cp-019`, and the key is the leaf's, private to storage's uid);
//! 3. the stand-ins, loaded once by the caller: `[metadata] catalog` verified under the same bundle's root pin at its
//!    durable floor ([`crate::catalog_source::stand_ins`]); no catalog, or a refused one, is [`ProductStandIns::None`],
//!    so every `ReadPolicyState` is `MD_VALUE_MALFORMED` before any snapshot (OD-MD-36 C1; no fallback).
//!
//! Any refusal of 1 or 2 builds no host (78). [`build`] takes the identity and the stand-ins and adds the PD connection
//! over mutual TLS whose CA is that meta plane, never the service plane (70 on a failure, as the bed's host).
//!
//! The adapter's other ports are honest absences until their owners deliver them: no `s3-credential-seal` ring
//! ([`NoCredentialRing`]: `LookupCredential` refuses, ring not held), no SEAM-06 trusted time ([`NoTrustedTime`]), and
//! no `cp019-token-root` ring (`()`: `ResolveRead` cannot seal). The product start runs no acceptor until P8 (OD-LK-25),
//! so nothing hands this host a session yet.
// SEAM-03 INV-MD-61 OD-MD-36: the product host's stand-ins are the signed catalog or none, never a bed source

use std::time::Duration;

use nv_stx_auth::s3cred::{AuthError, Clock, SECRET_LEN, SealedSecret, SecretOpener};
use nv_stx_cp_019_tikv_metadata::authority::TikvAuthority;
use nv_stx_cp_019_tikv_metadata::catalog::ProductStandIns;
use nv_stx_cp_019_tikv_metadata::client::{MetaCaBundle, MetaLink, MetaTls};
use nv_stx_cp_019_tikv_metadata::gc_safepoint::{BrokerLease, GcConfig};
use nv_stx_cp_019_tikv_metadata::lb_adapter::{AdapterPorts, LbAdapter};
use nv_stx_identity::meta_identity::{self, MetaIdentity, MetaIdentitySource};
use nv_stx_identity::service_identity::{self, ServiceIdentity, ServiceIdentitySource};
use nv_stx_types::id::{ClusterId, CredentialId};
use nv_stx_types::{NamespaceScope, ServiceRole};
use zeroize::Zeroizing;

use crate::config::{IdentityStore, StorageConfig};

/// The longest the build waits for CP-019's PD connection (the bed host's bound).
const PD_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// CP-019's per-request TiKV timeout (the bed host's).
const TIKV_REQUEST_TIMEOUT: Duration = Duration::from_secs(2);
/// The key's name in storage's product key store (`acceptor`'s).
const KEY_NAME: &str = "storage-service";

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
/// The start loads the catalog once from `service.bundle()` (step 3, [`crate::catalog_source::stand_ins`]) and hands
/// the one [`ProductStandIns`] value to [`build`] and to the pool registration (P7b, lane nv-stx7): never a second load.
#[derive(Debug)]
pub(crate) struct ProductIdentity {
    pub(crate) service: ServiceIdentity,
    pub(crate) meta: MetaIdentity,
    pub(crate) cluster: ClusterId,
}

/// The identity half (module docs, steps 1-2) at SEAM-06 trusted time `now_ms`.
///
/// # Errors
/// [`ProductRefused::Config`] naming the `identity.store` key that refuses.
pub(crate) fn identity(
    store: &IdentityStore,
    now_ms: u64,
) -> Result<ProductIdentity, ProductRefused> {
    let Some(meta) = store.meta.as_ref() else {
        return Err(ProductRefused::Config(
            "identity.store.metadata_trust_bundle: no meta-plane credential, so no META host"
                .to_owned(),
        ));
    };
    let src = ServiceIdentitySource {
        root_spki_sha256: store.root_spki_sha256,
        trust_bundle: store.trust_bundle.clone(),
        service_cert_chain: store.service_cert_chain.clone(),
        key_store: store.key_store.clone(),
        key_name: KEY_NAME.to_owned(),
        admission_result: store.admission_result.clone(),
        // the residual P3a names: the held bundle generation is not persisted yet
        min_bundle_generation: 0,
    };
    // SEAM-13 INV-ID-56: the product trust root is the signed bundle under the pinned root
    let si = service_identity::load(&src, ServiceRole::Storage, now_ms).map_err(|e| {
        ProductRefused::Config(format!(
            "identity.store.{}: {} ({})",
            e.input,
            e.reason,
            e.code.as_str()
        ))
    })?;
    // SEAM-13 INV-ID-25: the meta-plane credential is checked against the same bundle's meta plane, never the svc plane
    let m = meta_identity::load(
        &MetaIdentitySource {
            ca: meta.ca.clone(),
            cert_chain: meta.cert_chain.clone(),
            key: meta.key.clone(),
        },
        &si,
        ServiceRole::Storage,
        now_ms,
    )
    .map_err(|e| {
        ProductRefused::Config(format!(
            "identity.store.metadata ({}): {} ({})",
            e.input,
            e.reason,
            e.code.as_str()
        ))
    })?;
    let cluster = ClusterId::from_bytes(si.bundle().cluster_id()).map_err(|_| {
        ProductRefused::Config("identity.store.trust_bundle: the cluster ID is all zero".to_owned())
    })?;
    Ok(ProductIdentity {
        service: si,
        meta: m,
        cluster,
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
    let s = id;
    // F (operator ruling q40): plaintext only when every PD endpoint is loopback (checked at parse and by CP-019)
    let link = if cfg.tikv_loopback_plaintext {
        MetaLink::LoopbackPlaintext
    } else {
        // SEAM-13 INV-ID-25: the PD/TiKV CA is the meta-plane file meta_identity checked, never the service plane
        MetaLink::Mtls(MetaTls {
            ca: MetaCaBundle::from_meta_plane_pem(s.meta.ca().to_path_buf()),
            cert: s.meta.cert_chain().to_path_buf(),
            key: s.meta.key().to_path_buf(),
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
        Ok(Ok(a)) => a.with_optimistic_publication(cfg.optimistic_put_publication),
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
    // current no snapshot starts (fail closed). Its keeper runs with the product exec host (P8)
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
    Ok(adapter(stand_ins, authority, s.cluster))
}

#[cfg(test)]
mod tests;
