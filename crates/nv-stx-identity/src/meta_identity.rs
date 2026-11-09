//! A service's meta-plane identity in a product build (SEAM-13 §3.1 `meta` plane, §3.15a's three meta-plane inputs in
//! their product form): the client credential CP-019 presents to PD and TiKV. Only `storage/q/cp-019` holds one
//! (INV-ID-25: never nv-stx-lb). P5 of the product data path, beside P2's [`crate::service_identity`].
//!
//! The meta plane's trust root is the signed bundle P2 verified ([`ServiceIdentity::bundle`]): its `meta` plane is the
//! only CA set, and the chain must name the same node as the service identity. CP-019's pinned TiKV client reads its
//! CA, certificate and key **by path, as PEM** (`tikv_client::SecurityManager::load`), so the three inputs stay files.
//! [`load`] proves that those files are the ones the bundle allows before any dial:
//! 1. **The CA file** (PEM) holds exactly the bundle's `meta` plane certificates, no more and no fewer, so the file
//!    the client reads can add no CA the signed bundle does not name. An empty `meta` plane is refused.
//! 2. **The chain** (PEM, leaf first) verifies to that plane at `now` with clientAuth (§3.15 checks 1 and 2).
//! 3. **The leaf's identity URI** (§3.12) names the bundle's trust domain and cluster, the service identity's node, the
//!    caller's role and the qualifier `cp-019`.
//! 4. **The key file** is a regular file (never a symlink) owned by the process uid with no group or other bits
//!    (INV-ID-58, through [`check_owned_by_process`]). It holds a P-256 PKCS#8 `PRIVATE KEY` whose SPKI is the leaf's
//!    (A4, INV-ID-57). It is PEM only because the pinned client reads PEM. Its bytes are zeroized after the check, and
//!    no message carries them (INV-ID-14).
//!
//! The caller passes `now` from its trusted time (SEAM-06; nothing here reads a clock). Every refusal is one
//! [`LoadError`] naming the input and carrying its §6.1 code. The files are re-read later by the client; [`load`]
//! runs once before READY, as the bed's meta host does with `identity.files.metadata_*`.

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair};
use nv_stx_types::ServiceRole;
use rustls::pki_types::pem::{PemObject, SectionKind};
use rustls::pki_types::{CertificateDer, UnixTime};
use zeroize::Zeroizing;

use crate::cert::pem_certificates;
use crate::evidence::IdCode;
use crate::keystore::{check_owned_by_process, spki};
use crate::names::{LeafUsage, VerifiedLeaf};
use crate::peer_binding::leaf_spki;
use crate::service_identity::{LoadError, ServiceIdentity, read_regular, refused};
use crate::trust::Plane;

/// The meta-plane client's qualifier (§3.1: CP-019's broker is `storage/q/cp-019`).
pub const META_QUALIFIER: &str = "cp-019";

/// Upper bound of a PEM input (CA set, chain or key).
const MAX_PEM: u64 = 64 * 1024;

/// Where the meta-plane credential comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MetaIdentitySource {
    /// The meta-plane CA set, PEM: exactly the bundle's `meta` plane.
    pub ca: PathBuf,
    /// The leaf-first meta-plane certificate chain, PEM.
    pub cert_chain: PathBuf,
    /// The meta-plane key, a PKCS#8 `PRIVATE KEY` PEM, private to the process uid.
    pub key: PathBuf,
}

/// A meta-plane credential whose three files [`load`] checked. Only [`load`] makes one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MetaIdentity {
    src: MetaIdentitySource,
}

impl MetaIdentity {
    /// The CA file (the bundle's `meta` plane; never the `svc` plane).
    pub fn ca(&self) -> &Path {
        &self.src.ca
    }
    /// The chain file.
    pub fn cert_chain(&self) -> &Path {
        &self.src.cert_chain
    }
    /// The key file.
    pub fn key(&self) -> &Path {
        &self.src.key
    }
}

fn der_set(certs: &[CertificateDer<'_>]) -> Vec<Vec<u8>> {
    let mut v: Vec<Vec<u8>> = certs.iter().map(|c| c.as_ref().to_vec()).collect();
    v.sort();
    v.dedup();
    v
}

/// The SPKI of the first `PRIVATE KEY` section of `pem`, a P-256 PKCS#8 key (anything else is `None`).
fn key_spki(pem: &[u8]) -> Option<Vec<u8>> {
    for section in <(SectionKind, Vec<u8>)>::pem_slice_iter(pem) {
        let (kind, der) = section.ok()?;
        // SEAM-13 INV-ID-14: the key bytes go into a zeroizing buffer at once
        let der = Zeroizing::new(der);
        if kind == SectionKind::PrivateKey {
            let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &der).ok()?;
            return spki(&pair).ok();
        }
    }
    None
}

/// Checks `src` against `svc`'s verified bundle and node for `role` at the caller's trusted time `now_ms` (module docs).
///
/// # Errors
/// [`LoadError`] for the first check that fails.
pub fn load(
    src: &MetaIdentitySource,
    svc: &ServiceIdentity,
    role: ServiceRole,
    now_ms: u64,
) -> Result<MetaIdentity, LoadError> {
    let bundle = svc.bundle();
    let plane = bundle.plane(Plane::Meta);
    if plane.is_empty() {
        return Err(refused(
            "trust_bundle",
            "the bundle has no meta plane",
            IdCode::CertChainInvalid,
        ));
    }
    // SEAM-13 INV-ID-25: the meta CA file is exactly the signed bundle's meta plane, never the svc plane or an extra CA
    let ca_pem = read_regular(&src.ca, MAX_PEM, "ca")?;
    let ca = pem_certificates(&ca_pem).map_err(|c| refused("ca", "no certificate", c))?;
    let signed: Vec<CertificateDer<'_>> = plane
        .iter()
        .map(|c| CertificateDer::from(c.as_slice()))
        .collect();
    if der_set(&ca) != der_set(&signed) {
        return Err(refused(
            "ca",
            "is not exactly the bundle's meta plane",
            IdCode::CertChainInvalid,
        ));
    }
    let pem = read_regular(&src.cert_chain, MAX_PEM, "cert_chain")?;
    let chain = pem_certificates(&pem).map_err(|c| refused("cert_chain", "no certificate", c))?;
    let now = UnixTime::since_unix_epoch(core::time::Duration::from_millis(now_ms));
    // SEAM-13 INV-ID-57: the meta chain reaches the bundle's meta plane (clientAuth: storage dials PD and TiKV)
    let leaf = VerifiedLeaf::verify(&chain, &signed, now, LeafUsage::ClientAuth).map_err(|c| {
        refused(
            "cert_chain",
            "does not verify to the bundle's meta plane",
            c,
        )
    })?;
    // SEAM-13 INV-ID-17: a meta leaf of another trust domain or cluster is refused before the role and key checks
    if leaf.trust_domain() != bundle.trust_domain()
        || *leaf.uri().cluster().as_bytes() != bundle.cluster_id()
    {
        return Err(refused(
            "cert_chain",
            "leaf names another trust domain or cluster than the bundle",
            IdCode::TrustDomainMismatch,
        ));
    }
    if leaf.uri().node() != svc.node_id() {
        return Err(refused(
            "cert_chain",
            "leaf names another node than the service identity",
            IdCode::RoleMismatch,
        ));
    }
    // SEAM-13 INV-ID-25: only storage's CP-019 broker holds a meta leaf
    if leaf.uri().role() != role || leaf.uri().qualifier() != Some(META_QUALIFIER) {
        return Err(refused(
            "cert_chain",
            "leaf is not this role's cp-019 meta client",
            IdCode::RoleMismatch,
        ));
    }
    // SEAM-13 INV-ID-58: the private key file is the process's own, with no group or other bits
    let m = fs::symlink_metadata(&src.key)
        .map_err(|e| refused("key", e, IdCode::KeyPossessionFailed))?;
    if !m.file_type().is_file() {
        return Err(refused(
            "key",
            "not a regular file",
            IdCode::KeyPossessionFailed,
        ));
    }
    if m.permissions().mode() & 0o077 != 0 {
        return Err(refused(
            "key",
            format!("mode {:o} has group or other bits", m.mode() & 0o777),
            IdCode::KeyPossessionFailed,
        ));
    }
    check_owned_by_process(&m).map_err(|e| refused("key", e, IdCode::KeyPossessionFailed))?;
    let key_pem = Zeroizing::new(read_regular(&src.key, MAX_PEM, "key")?);
    let leaf_der = chain
        .first()
        .map(|c| c.as_ref().to_vec())
        .unwrap_or_default();
    // SEAM-13 INV-ID-57: A4, the key file holds the meta leaf's key
    let key = key_spki(&key_pem);
    if key.is_none() || key != leaf_spki(&leaf_der) {
        return Err(refused(
            "key",
            "is not a P-256 PKCS#8 key of the meta certificate",
            IdCode::KeyPossessionFailed,
        ));
    }
    Ok(MetaIdentity { src: src.clone() })
}
