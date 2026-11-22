//! The metadata catalog (S1.23 P6): the product door [`SignedCatalog::from_signed`], which serves the same stand-ins in
//! every build (`default` and `generic` included), and CP-019's adapter ports over the catalog.
//!
//! **One parser, one verifier (S1.23 P11).** The `nv-stx.bed-metadata-source.v1` document's types, its parser and every
//! document rule, and the post-signature checks, live in [`nv_stx_metadata::catalog`], so nv-stx-lb reads the same
//! catalog without linking CP-019; this module re-exports them, and `nv_stx_cp_019_tikv_metadata::catalog::X` paths
//! keep resolving. The signature has one verifier, SEAM-13 `trust::verify_catalog`, and it stays here because
//! nv-stx-metadata links no identity crate. See [`nv_stx_metadata::catalog`] for the rows the document answers and
//! the `endpoints[].front` object.
//!
//! **Two doors, one parser.** The bed's `bed_source::BedConfigSource` (feature `bed-config-source` only) reads the file
//! unsigned under a verified `dev-*` domain and adds the ring members from 0600 key files. The product door reads it
//! only as a v1 metadata catalog signed by the cluster identity root (SEAM-13 `trust::verify_catalog`, content type
//! `trust::CATALOG_CONTENT_TYPE`) under the same root pin the node's trust bundle verifies under, then hands the
//! verified generation and document to [`Catalog::from_verified`] with the bundle's values, and:
//! - refuses an unsigned document, a bad signature or a tampered byte, another root, and a trust bundle presented as a
//!   catalog (`ID_CERT_CHAIN_INVALID`);
//! - refuses a document whose `trust_domain` is not the verified bundle's (`ID_TRUST_DOMAIN_MISMATCH`) or whose
//!   `cluster` is not the bundle's cluster;
//! - refuses ring rows (`token_root`, `s3_credential_seal` and their `_active` keys): ring members come from SEAM-13
//!   §3.19 delivery, never from a file, so a product catalog holds no key and names no key file.
// SEAM-03 INV-MD-61 OD-MD-29: every stand-in here leaves when its owner's record or API lands

use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::lb_adapter::{
    EndpointDirectory, FencedFacts, GuardStandIns, HolderDirectory, NamespaceAuthorityStandIn,
    ServiceAssignments,
};
use core::num::NonZeroU64;
use nv_stx_identity::evidence::IdCode;
use nv_stx_identity::trust::{VerifiedTrustBundle, verify_catalog};
use nv_stx_types::generation::EndpointGeneration;
use nv_stx_types::id::{ClusterId, EndpointId, NodeId, PrincipalId};
use nv_stx_types::topology::InstanceRef;
use nv_stx_types::{NamespaceScope, ServiceInstanceRef};

// (S1.23 P11) the document's one parser and its rows, moved to nv-stx-metadata
pub use nv_stx_metadata::catalog::{
    Catalog, CatalogPoolRow, DefaultBucketProfile, DocumentError, FrontEndpoint, FrontState,
    MAX_FILE_LEN, MAX_POOLS, NamespaceFacts, RingRows, SCHEMA, SealRow, TokenRootRow,
};

/// Why a catalog (or the bed source) refuses to load. Each refusal names a key and a rule, never a value; the caller
/// exits 78.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SourceError {
    /// The trust gate: the bed's `dev-*` domain gate (C2), or the product catalog's signature and trust domain.
    Identity(IdCode),
    /// The file cannot be read, or is larger than [`MAX_FILE_LEN`].
    File { path: PathBuf, rule: &'static str },
    /// The JSON does not parse as the schema, or names an unknown key. The parser's position only, never a value.
    Shape { line: usize, column: usize },
    /// A field breaks its rule.
    Field {
        key: &'static str,
        rule: &'static str,
    },
    /// A ring key file breaks its rule (the bed source only).
    KeyFile { path: PathBuf, rule: &'static str },
}

impl SourceError {
    /// The SEAM-19 rule name of a configuration refusal (the storage precedent, `config.rs`), or the SEAM-13 code
    /// name of a trust refusal.
    pub fn rule(&self) -> &'static str {
        match self {
            Self::Identity(c) => c.as_str(),
            Self::Shape { .. } => "DEP_CONFIG_UNKNOWN_KEY",
            Self::File { .. } | Self::Field { .. } | Self::KeyFile { .. } => "DEP_CONFIG_INVALID",
        }
    }
}

impl fmt::Display for SourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Identity(c) => write!(
                f,
                "the node's trust domain refuses the metadata source: {}",
                c.as_str()
            ),
            Self::File { path, rule } | Self::KeyFile { path, rule } => {
                write!(f, "`{}`: {rule}", path.display())
            }
            Self::Shape { line, column } => write!(
                f,
                "not a {SCHEMA} document, or an unknown key (line {line}, column {column})"
            ),
            Self::Field { key, rule } => write!(f, "`{key}`: {rule}"),
        }
    }
}

impl std::error::Error for SourceError {}

impl From<DocumentError> for SourceError {
    /// A document refusal keeps its key and rule; the two trust refusals of [`Catalog::from_verified`] are the SEAM-13
    /// codes the product door has always answered.
    fn from(e: DocumentError) -> Self {
        match e {
            DocumentError::Shape { line, column } => Self::Shape { line, column },
            DocumentError::Field { key, rule } => Self::Field { key, rule },
            // SEAM-13 INV-ID-12: a rollback is the SEAM-13 code, as before the move
            DocumentError::FloorRollback => Self::Identity(IdCode::FloorRollback),
            // SEAM-13 INV-ID-17: another trust domain is the SEAM-13 code, as before the move
            DocumentError::TrustDomainMismatch => Self::Identity(IdCode::TrustDomainMismatch),
        }
    }
}

// the bed source's ring-row rules (the document rules are nv-stx-metadata's)
#[cfg(feature = "bed-config-source")]
pub(crate) fn field(key: &'static str, rule: &'static str) -> SourceError {
    SourceError::Field { key, rule }
}

#[cfg(feature = "bed-config-source")]
pub(crate) fn duplicate<T: PartialEq>(items: &[T]) -> bool {
    items
        .iter()
        .enumerate()
        .any(|(i, a)| items[..i].contains(a))
}

/// The file at `path`, at most [`MAX_FILE_LEN`] bytes.
pub(crate) fn read_bounded(path: &Path) -> Result<Vec<u8>, SourceError> {
    let bad = |rule| SourceError::File {
        path: path.to_path_buf(),
        rule,
    };
    let md = std::fs::metadata(path).map_err(|_| bad("cannot be read"))?;
    if md.len() > MAX_FILE_LEN {
        return Err(bad("is larger than 64 KiB"));
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_FILE_LEN + 1).read_to_end(&mut bytes))
        .map_err(|_| bad("cannot be read"))?;
    if bytes.len() as u64 > MAX_FILE_LEN {
        return Err(bad("is larger than 64 KiB"));
    }
    Ok(bytes)
}

/// The product door of the signed catalog (S1.23 P6), on nv-stx-metadata's [`Catalog`]: SEAM-13
/// `trust::verify_catalog`, then [`Catalog::from_verified`]. Bring it into scope to call `Catalog::from_signed` and
/// `Catalog::load_signed`.
pub trait SignedCatalog: Sized {
    /// Loads the signed catalog at `path` (product door; see the module note).
    ///
    /// # Errors
    /// [`SourceError`]: `File` for an unreadable or oversized file, then as [`from_signed`](Self::from_signed).
    fn load_signed(
        path: &Path,
        bundle: &VerifiedTrustBundle,
        floor: u64,
    ) -> Result<Self, SourceError>;

    /// The catalog in `signed`, a v1 metadata catalog the cluster identity root signed, for a node whose trust bundle
    /// `bundle` verified under its root pin, at a catalog generation not below `floor` (the highest generation the node
    /// has accepted, at least 1; the caller keeps it durable).
    ///
    /// # Errors
    /// [`SourceError::Identity`]: `ID_CERT_CHAIN_INVALID` when `signed` is not a catalog signed by the bundle's pinned
    /// root (unsigned, bad signature, tampered byte, another root, another content type, a malformed payload);
    /// `ID_FLOOR_ROLLBACK` for a generation below `floor` (a `floor` of 0 too: it is never a default);
    /// `ID_TRUST_DOMAIN_MISMATCH` when its `trust_domain` is not the bundle's. [`SourceError::Field`] for a `cluster`
    /// other than the bundle's, for any ring row, and for every document rule; [`SourceError::Shape`] for the schema.
    /// Never a value.
    fn from_signed(
        signed: &[u8],
        bundle: &VerifiedTrustBundle,
        floor: u64,
    ) -> Result<Self, SourceError>;
}

impl SignedCatalog for Catalog {
    fn load_signed(
        path: &Path,
        bundle: &VerifiedTrustBundle,
        floor: u64,
    ) -> Result<Self, SourceError> {
        Self::from_signed(&read_bounded(path)?, bundle, floor)
    }

    fn from_signed(
        signed: &[u8],
        bundle: &VerifiedTrustBundle,
        floor: u64,
    ) -> Result<Self, SourceError> {
        // SEAM-13 INV-ID-57: the catalog counts only under the root pin its own bundle verified under, with the
        // catalog's own content type; the caller cannot pair another pin
        let verified = verify_catalog(signed, bundle.root_pin())
            .map_err(|e| SourceError::Identity(e.id_code()))?;
        // SEAM-13 INV-ID-12: the floor, the trust domain (INV-ID-17), the cluster and the ring rule (SEAM-03 INV-MD-61)
        // are nv-stx-metadata's one post-signature check, over the bundle's own values
        Ok(Catalog::from_verified(
            verified.generation,
            &verified.document,
            floor,
            bundle.trust_domain(),
            &bundle.cluster_id(),
        )?)
    }
}

impl EndpointDirectory for Catalog {
    fn namespace_of(&self, e: &EndpointId, g: EndpointGeneration) -> Option<NamespaceScope> {
        self.endpoints()
            .iter()
            .find(|(id, gen_, _)| id == e && *gen_ == g)
            .map(|(_, _, s)| *s)
    }
}

impl ServiceAssignments for Catalog {
    fn is_assigned(&self, peer: &ServiceInstanceRef, scope: &NamespaceScope) -> bool {
        self.assignments()
            .iter()
            .any(|(node, s)| *node == peer.node && s == scope)
    }
}

// SEAM-03 INV-MD-61 OD-MD-29: (S1.23 P6) sealed here; its rows are checked at load and, in product, only under the
// cluster root's signature
impl crate::lb_adapter::seal::Sealed for Catalog {}

// SEAM-25 INV-BIL-30: (S4.20 slice 1; SEAM-03 OD-MD-29) the assignment rows and the bed-only producer rows; a product catalog
// has no producer row (the product door refuses them), so it accepts no append
impl crate::lb_adapter::MeterAcceptance for Catalog {
    fn assigned_scope(
        &self,
        peer: &ServiceInstanceRef,
        namespace: &nv_stx_types::id::NamespaceId,
    ) -> Option<NamespaceScope> {
        Catalog::assigned_scope(self, &peer.node, namespace)
    }
    fn producer_of(
        &self,
        node: &NodeId,
        kind: u8,
        index: u16,
    ) -> Option<nv_stx_types::id::ProducerId> {
        Catalog::producer_of(self, node, kind, index)
    }
}

impl GuardStandIns for Catalog {
    fn principal_mirror(
        &self,
        scope: &NamespaceScope,
        principal: &PrincipalId,
    ) -> Option<NonZeroU64> {
        self.facts(scope)?
            .principal_mirrors
            .iter()
            .find(|(p, ..)| p == principal)
            .map(|(_, g, _)| *g)
    }
    // SEAM-03 INV-MD-02 OD-MD-29: (0.32) only the asked namespace's row of that principal, never another namespace's
    // SEAM-03 INV-MD-16: (0.32 §12 D13) the facts and the generation come from that one tuple, never two lookups
    fn principal_facts(
        &self,
        scope: &NamespaceScope,
        principal: &PrincipalId,
    ) -> Option<FencedFacts> {
        self.facts(scope)?
            .principal_mirrors
            .iter()
            .find(|(p, ..)| p == principal)
            .map(|(_, g, f)| FencedFacts {
                facts: *f,
                mirror_generation: *g,
            })
    }
    fn tenant_mirror(&self, scope: &NamespaceScope) -> Option<NonZeroU64> {
        self.facts(scope).map(|n| n.tenant_mirror)
    }
    fn namespace_owner(&self, scope: &NamespaceScope) -> Option<PrincipalId> {
        self.facts(scope)?.owner
    }
    fn namespace_authority(&self, scope: &NamespaceScope) -> Option<NamespaceAuthorityStandIn> {
        self.facts(scope).map(|n| n.authority.clone())
    }
    // SEAM-03 INV-MD-02 OD-MD-29: (0.30) only the asked scope's endpoint rows, matched on the whole (tenant, namespace)
    fn endpoints_of(&self, scope: &NamespaceScope) -> Vec<(EndpointId, EndpointGeneration)> {
        self.endpoints()
            .iter()
            .filter(|(_, _, s)| s == scope)
            .map(|(e, g, _)| (*e, *g))
            .collect()
    }
}

// SEAM-03 INV-MD-33 OD-MD-29: (0.22) the ResolveRead holder map; a hint, never authority
impl HolderDirectory for Catalog {
    fn instance_of(&self, node: &NodeId) -> Option<InstanceRef> {
        self.holders()
            .iter()
            .find(|(n, _)| n == node)
            .map(|(_, i)| *i)
    }
}

/// A product build's stand-in source (S1.23 P6; lane nv-stx8's OD-MD-36 conditions): either no catalog, which is
/// exactly [`NoStandIns`](crate::lb_adapter::NoStandIns) (every port answers "not held", so the adapter refuses before
/// any read), or one catalog that [`SignedCatalog::from_signed`] accepted. There is no third source and no fallback: a
/// catalog that fails to load is `None` too (logged by the caller), never a partly served catalog or another source.
#[derive(Clone, Debug, Default)]
pub enum ProductStandIns {
    /// No `[metadata] catalog`: the product path of SEAM-03 OD-MD-36 C1.
    #[default]
    None,
    /// A root-signed catalog at a generation not below its floor.
    Catalog(std::sync::Arc<Catalog>),
}

impl ProductStandIns {
    fn catalog(&self) -> Option<&Catalog> {
        match self {
            Self::None => None,
            Self::Catalog(c) => Some(c),
        }
    }

    /// (S1.18 verifier step 4) The cluster the verified catalog names (bound to the trust bundle's cluster at load), the
    /// one a cluster session's audience is checked against; `None` without a catalog, and a cluster session lookup then
    /// fails closed (`cluster_session::resolve`).
    #[must_use]
    pub fn cluster(&self) -> Option<ClusterId> {
        self.catalog().map(Catalog::cluster)
    }

    /// (S4.19 slice (c), tenant `/usage`) The verified catalog's namespaces of `tenant`; `None` without a catalog, and
    /// a tenant usage read then fails closed rather than summing nothing.
    #[must_use]
    pub fn tenant_namespaces(
        &self,
        tenant: &nv_stx_types::id::TenantId,
    ) -> Option<Vec<nv_stx_types::id::NamespaceId>> {
        self.catalog().map(|c| c.tenant_namespaces(tenant))
    }

    /// (S4.20 P1b-2a, the XO's ruling and SEAM-03 owner nv-stx5's R1 of 19 November 2026) The namespaces the verified
    /// catalog assigns `node` (`assignments[]`), in file order: the only namespaces a product start registers a pinned
    /// outbox consumer in. Empty without a catalog or for a node it does not assign, never a wildcard.
    // SEAM-03 INV-MD-61 OD-MD-29: the same rows `is_assigned` answers from, never a wider set
    #[must_use]
    pub fn assigned_namespaces(&self, node: &nv_stx_types::id::NodeId) -> Vec<NamespaceScope> {
        self.catalog()
            .map(|c| c.assigned_namespaces(node))
            .unwrap_or_default()
    }

    /// (S4.19 T1 slice 6, a system caller's `namespaces.get`) The tenants the verified catalog lists `namespace` under
    /// (`namespaces[]` rows of that namespace ID, in file order; empty for a namespace it does not list); `None` without
    /// a catalog, and the system namespace read then fails closed.
    // SEAM-03 INV-MD-61 OD-MD-36: the stand-in for the namespace's NamespaceOwnership row until a record body exists
    #[must_use]
    pub fn namespace_tenants(
        &self,
        namespace: &nv_stx_types::id::NamespaceId,
    ) -> Option<Vec<nv_stx_types::id::TenantId>> {
        self.catalog().map(|c| {
            c.namespaces()
                .into_iter()
                .filter(|s| s.namespace == *namespace)
                .map(|s| s.tenant)
                .collect()
        })
    }
}

impl EndpointDirectory for ProductStandIns {
    fn namespace_of(&self, e: &EndpointId, g: EndpointGeneration) -> Option<NamespaceScope> {
        self.catalog()?.namespace_of(e, g)
    }
}

impl ServiceAssignments for ProductStandIns {
    fn is_assigned(&self, peer: &ServiceInstanceRef, scope: &NamespaceScope) -> bool {
        self.catalog().is_some_and(|c| c.is_assigned(peer, scope))
    }
}

// SEAM-03 INV-MD-61 OD-MD-36: (S1.23 P6) sealed here; `None` serves exactly what `NoStandIns` serves
impl crate::lb_adapter::seal::Sealed for ProductStandIns {}

impl GuardStandIns for ProductStandIns {
    fn principal_mirror(
        &self,
        scope: &NamespaceScope,
        principal: &PrincipalId,
    ) -> Option<NonZeroU64> {
        self.catalog()?.principal_mirror(scope, principal)
    }
    fn principal_facts(
        &self,
        scope: &NamespaceScope,
        principal: &PrincipalId,
    ) -> Option<FencedFacts> {
        self.catalog()?.principal_facts(scope, principal)
    }
    fn tenant_mirror(&self, scope: &NamespaceScope) -> Option<NonZeroU64> {
        self.catalog()?.tenant_mirror(scope)
    }
    fn namespace_owner(&self, scope: &NamespaceScope) -> Option<PrincipalId> {
        self.catalog()?.namespace_owner(scope)
    }
    fn namespace_authority(&self, scope: &NamespaceScope) -> Option<NamespaceAuthorityStandIn> {
        self.catalog()?.namespace_authority(scope)
    }
    fn endpoints_of(&self, scope: &NamespaceScope) -> Vec<(EndpointId, EndpointGeneration)> {
        self.catalog()
            .map(|c| c.endpoints_of(scope))
            .unwrap_or_default()
    }
}

impl HolderDirectory for ProductStandIns {
    fn instance_of(&self, node: &NodeId) -> Option<InstanceRef> {
        self.catalog()?.instance_of(node)
    }
}

#[cfg(test)]
#[path = "catalog_tests.rs"]
mod tests;
