//! S1.23 P3b-2 S4: where the exec server's stand-ins, namespace assignments, pool row and rings come from.
//!
//! - The bed's [`SharedBedSource`] (`bed-config-source` only): the bed file loaded once, the same instance the bed META
//!   host serves (SEAM-03 OD-MD-36 rule (3)); its key files are the credential-seal and token-root rings.
//! - The product's [`ProductSource`]: the start's signed catalog ([`ProductStandIns`]; `None` holds no namespace, no
//!   assignment and no pool row, so every Dispatch is refused before any read, OD-MD-36 C1) and the rings P9 delivered
//!   ([`ProductRings`]). Nothing here reads the environment or a bed file.
//!
//! The trait is the one seam between [`super::serve::ExecHost`] and either source; it adds no rule of its own.

use std::path::PathBuf;
use std::sync::Arc;

use nv_stx_auth::s3cred::SecretSealer;
use nv_stx_cp_019_tikv_metadata::catalog::{CatalogPoolRow, ProductStandIns};
use nv_stx_cp_019_tikv_metadata::lb_adapter::GuardStandIns;
use nv_stx_cp_019_tikv_metadata::token_seal::TokenRootRing;
use nv_stx_types::id::{NodeId, PoolId};
use nv_stx_types::scope::NamespaceScope;

use crate::product_rings::ProductRings;

/// The exec server's metadata stand-ins and rings (module doc).
pub(crate) trait ExecSource: Clone + Send + Sync + 'static {
    /// The sealed SEAM-03 stand-ins the exec reads take (`ExecReads`).
    type StandIns: GuardStandIns + Clone + Send + Sync + 'static;

    /// The stand-ins, for the exec reads.
    fn stand_ins(&self) -> Self::StandIns;

    /// The namespaces `node` holds a ServiceAssignment for: the expansion of a `pool` service scope (D9-4 pilot).
    /// Empty for a node the source does not assign.
    fn assigned_namespaces(&self, node: &NodeId) -> Vec<NamespaceScope>;

    /// The mount and pool ID of each of `node`'s pool rows, in the source's order (S6.27: one per data drive); empty when
    /// the source names none.
    fn pool_rows(&self, node: &NodeId) -> Vec<(PathBuf, PoolId)>;

    /// The credential-seal ring's sealer (SEAM-14 INV-AUZ-42: the Active member only), for CreateTenantPrincipal.
    fn sealer(&self) -> &dyn SecretSealer;

    /// The token-root ring (SEAM-03 §3.10), for the namespace's writer-lock token key.
    fn token_root(&self) -> &dyn TokenRootRing;

    /// S4.32 S6r M3: every namespace the source lists (`namespaces[]`, the OD-MD-29 stand-in of the cluster's Active
    /// namespaces), whatever `assignments[]` or this node's pools say, as the source holds it now; `None` when the
    /// source lists none (a product start with no catalog). Each namespace's own live view still decides whether it is
    /// counted.
    fn listed_namespaces(&self) -> Option<Vec<NamespaceScope>>;

    /// The storage nodes the source's `holders[]` rows name (q90 Q3: the nodes whose NodeWindow rows a DeleteBucket
    /// fences, a bed's only). Empty by default: a product source keeps no window, so it fences nothing.
    #[cfg(feature = "bed-config-source")]
    fn holder_nodes(&self) -> Vec<NodeId> {
        Vec::new()
    }

    /// q90 Q2: the source's storage-node count (`holders[]`) and the namespaces whose NodeWindow rows this node settles
    /// at its start (`bench_ack::starts_window` decides from the count), `None` when it keeps no window: a product
    /// source never does (the window is a bed's only: its one-sync peers are decided by the membership record,
    /// `bench_ack::catalog_fallback`).
    #[cfg(feature = "bed-config-source")]
    fn window_source(&self) -> Option<(usize, Vec<NamespaceScope>)> {
        None
    }

    /// S6.29-P4a: a product source's holder nodes (the signed catalog's `holders[]`) and the namespaces whose NodeWindow
    /// rows a product start settles (`Catalog::namespaces`, the superset, as the one-sync fallback reads), `None` for a
    /// bed source (whose window is [`Self::window_source`]'s) and for a product start with no catalog (no exec server).
    /// The exec start decides from the holder count whether a window is kept (`node_window::starts_product_window`).
    fn product_window(&self) -> Option<(Vec<NodeId>, Vec<NamespaceScope>)> {
        None
    }

    /// S6.29-P4c: a product source's holder-node count (the signed catalog's `holders[]`, as [`Self::product_window`]
    /// lists them), `None` where that answers `None`. Kept apart so the start's one catalog read of the release and
    /// window lists (q150 P3-3) stays the only [`Self::product_window`] call.
    fn product_holder_count(&self) -> Option<usize> {
        None
    }
}

/// Every pool row of `rows` that names `node`, in order.
fn rows_of(rows: &[CatalogPoolRow], node: &NodeId) -> Vec<(PathBuf, PoolId)> {
    rows.iter()
        .filter(|r| r.node == *node)
        .map(|r| (r.mount.clone(), r.pool))
        .collect()
}

#[cfg(feature = "bed-config-source")]
mod bed {
    use super::*;
    use nv_stx_cp_019_tikv_metadata::bed_source::SharedBedSource;

    // SEAM-03 OD-MD-36: (rule (3)) the bed's one loaded source, never a second load of the file
    impl ExecSource for SharedBedSource {
        type StandIns = SharedBedSource;

        fn stand_ins(&self) -> Self::StandIns {
            self.clone()
        }

        fn assigned_namespaces(&self, node: &NodeId) -> Vec<NamespaceScope> {
            self.source().assigned_namespaces(node)
        }

        fn pool_rows(&self, node: &NodeId) -> Vec<(PathBuf, PoolId)> {
            rows_of(self.source().pools(), node)
        }

        fn sealer(&self) -> &dyn SecretSealer {
            self
        }

        fn token_root(&self) -> &dyn TokenRootRing {
            self
        }

        fn listed_namespaces(&self) -> Option<Vec<NamespaceScope>> {
            Some(self.source().namespaces())
        }

        fn holder_nodes(&self) -> Vec<NodeId> {
            self.source().holder_nodes()
        }

        fn window_source(&self) -> Option<(usize, Vec<NamespaceScope>)> {
            Some((self.source().holder_count(), self.source().namespaces()))
        }
    }
}

/// A product start's source: its signed catalog (or none) and the rings it installed.
#[derive(Clone)]
pub(crate) struct ProductSource {
    stand_ins: ProductStandIns,
    rings: Arc<ProductRings>,
}

impl ProductSource {
    /// The source over the start's catalog `stand_ins` and its delivered `rings` (the META host's same `Arc`).
    pub(crate) fn new(stand_ins: ProductStandIns, rings: Arc<ProductRings>) -> Self {
        Self { stand_ins, rings }
    }
}

impl ExecSource for ProductSource {
    type StandIns = ProductStandIns;

    fn stand_ins(&self) -> Self::StandIns {
        self.stand_ins.clone()
    }

    fn assigned_namespaces(&self, node: &NodeId) -> Vec<NamespaceScope> {
        // SEAM-03 OD-MD-36: (C1) no catalog assigns nothing
        match &self.stand_ins {
            ProductStandIns::Catalog(c) => c.assigned_namespaces(node),
            ProductStandIns::None => Vec::new(),
        }
    }

    fn pool_rows(&self, node: &NodeId) -> Vec<(PathBuf, PoolId)> {
        match &self.stand_ins {
            ProductStandIns::Catalog(c) => rows_of(c.pools(), node),
            ProductStandIns::None => Vec::new(),
        }
    }

    fn sealer(&self) -> &dyn SecretSealer {
        &self.rings.seal
    }

    fn token_root(&self) -> &dyn TokenRootRing {
        &self.rings.token_root
    }

    fn listed_namespaces(&self) -> Option<Vec<NamespaceScope>> {
        match &self.stand_ins {
            ProductStandIns::Catalog(c) => Some(c.namespaces()),
            ProductStandIns::None => None,
        }
    }

    fn product_window(&self) -> Option<(Vec<NodeId>, Vec<NamespaceScope>)> {
        match &self.stand_ins {
            ProductStandIns::Catalog(c) => Some((c.holder_nodes(), c.namespaces())),
            ProductStandIns::None => None,
        }
    }

    fn product_holder_count(&self) -> Option<usize> {
        match &self.stand_ins {
            ProductStandIns::Catalog(c) => Some(c.holder_nodes().len()),
            ProductStandIns::None => None,
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use nv_stx_identity::secrets::{
        RingInstall, RingKey, RingKeyState, RingPurpose, RingScope, ServiceSecretRing,
    };

    /// A P9 delivery with one Active member (key ID 7) in each ring.
    pub(crate) fn rings_with_active() -> ProductRings {
        let ring = |purpose, key: [u8; 32]| {
            RingInstall::Advanced(ServiceSecretRing {
                purpose,
                scope: RingScope::Cluster,
                generation: 1,
                keys: vec![RingKey {
                    key_id: 7,
                    state: RingKeyState::Active,
                    not_after_ms: u64::MAX,
                    secret: zeroize::Zeroizing::new(key),
                }],
            })
        };
        ProductRings::from_installed(vec![
            ring(RingPurpose::S3CredentialSeal, [0x51; 32]),
            ring(RingPurpose::Cp019TokenRoot, [0x52; 32]),
        ])
        .unwrap()
    }

    /// DENY (SEAM-03 OD-MD-36 C1): a product source with no catalog assigns no namespace and names no pool row, so a
    /// product exec host serves nothing from it. PRESERVE: the sealer and token root are the delivered rings' (the
    /// token root names their Active member).
    #[test]
    fn a_product_source_without_a_catalog_assigns_nothing() {
        let rings = Arc::new(rings_with_active());
        let src = ProductSource::new(ProductStandIns::None, Arc::clone(&rings));
        let node = NodeId::from_bytes([0x4D; 16]).unwrap();
        assert!(src.assigned_namespaces(&node).is_empty());
        assert!(src.pool_rows(&node).is_empty());
        assert_eq!(src.token_root().active(), Some(7));
        assert!(src.token_root().key(7).is_some());
    }
}
