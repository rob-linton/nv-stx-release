//! A service's own identity in a product build (SEAM-13 §3.4, §3.10, §3.15): the twin of the bed's `identity.files`
//! loaders (§3.15a) without their development trust roots. There is no unsigned admission-signers file (INV-ID-56) and no
//! PEM private key. The trust root is the signed [`crate::trust`] bundle under a pinned cluster identity root, and the
//! key lives in the role's [`FileKeyStore`]. P2 of the product data path (XO GO, 10 November 2026).
//!
//! [`load`] is refusal-only and runs once before READY. In order:
//! 1. **The bundle** is a regular file (never a symlink) of at most [`TRUST_BUNDLE_CAP`] bytes. It verifies under the
//!    pin, and its generation is at least the caller's held floor (`ID_FLOOR_ROLLBACK`).
//! 2. **The chain** (PEM, leaf first) verifies to the bundle's `svc` plane at `now`, with clientAuth.
//! 3. **The leaf's identity URI** (§3.12) names the bundle's trust domain and cluster and the caller's role.
//! 4. **The key** is the role key store's key `key_name`, and its SPKI is the leaf's (A4, INV-ID-57).
//! 5. **The decision** verifies under exactly one of the bundle's `admission-sign` member keys (§3.10). It must be bound
//!    to the leaf's SPKI, be of kind Service, name the caller's role and the URI's node, and be production unless the
//!    trust domain is `dev-*`.
//!
//! The caller passes `now` from its trusted time (SEAM-06; nothing here reads a clock). Revocation is not consulted
//! here: the consumer applies its feed after start (§3.16), exactly as the bed loaders do. Every refusal is one
//! [`LoadError`] naming the input and carrying its §6.1 code; no message carries key bytes.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use nv_stx_types::ServiceRole;
use nv_stx_types::id::NodeId;
use rustls::pki_types::{CertificateDer, UnixTime};

use crate::cert::{pem_certificates, verify_chain_to_bundle};
use crate::decision::{DecisionKind, DecisionMode, VerifyContext, verify_decision};
use crate::evidence::IdCode;
use crate::keystore::{FileKeyStore, ServiceKeyStore};
use crate::names;
use crate::peer_binding::{leaf_spki, leaf_spki_sha256};
use crate::trust::{Capability, Plane, TRUST_BUNDLE_CAP, VerifiedTrustBundle, verify_trust_bundle};

/// The largest certificate-chain PEM.
pub const MAX_CHAIN_PEM: u64 = 64 * 1024;
/// The audience a service decision must list (§3.10; the bed loaders' `PEER_AUDIENCE`).
pub const SERVICE_AUDIENCE: &str = crate::service_peer::PEER_AUDIENCE;

/// Where a service's identity comes from, and what it is held to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceIdentitySource {
    /// SHA-256 of the cluster identity root's DER SubjectPublicKeyInfo.
    pub root_spki_sha256: [u8; 32],
    /// The signed bundle ([`crate::trust`]).
    pub trust_bundle: PathBuf,
    /// The leaf-first certificate chain, PEM.
    pub service_cert_chain: PathBuf,
    /// The role key store directory ([`FileKeyStore`]).
    pub key_store: PathBuf,
    /// The key's name in the store.
    pub key_name: String,
    /// The signed admission decision (§3.10).
    pub admission_result: PathBuf,
    /// The highest bundle generation this service has accepted (0: none yet).
    pub min_bundle_generation: u64,
}

/// A refused identity: which input, why, and its §6.1 code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadError {
    /// The input, by its field name in [`ServiceIdentitySource`].
    pub input: &'static str,
    /// Why, in words (never key bytes).
    pub reason: String,
    /// The §6.1 code.
    pub code: IdCode,
}

impl core::fmt::Display for LoadError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}: {} ({:?})", self.input, self.reason, self.code)
    }
}

impl std::error::Error for LoadError {}

pub(crate) fn refused(
    input: &'static str,
    reason: impl core::fmt::Display,
    code: IdCode,
) -> LoadError {
    LoadError {
        input,
        reason: reason.to_string(),
        code,
    }
}

/// A verified identity. Only [`load`] makes one.
pub struct ServiceIdentity {
    bundle: VerifiedTrustBundle,
    chain: Vec<Vec<u8>>,
    keystore: FileKeyStore,
    key_name: String,
    admission_result: Vec<u8>,
    admission_id: [u8; 16],
    admission_generation: u64,
    node_id: NodeId,
    /// The role the leaf's identity URI and the decision both name ([`load`] steps 3 and 5).
    role: ServiceRole,
    device_admission: [u8; 16],
    service_key_spki_sha256: [u8; 32],
    leaf_serial: Vec<u8>,
    mode: DecisionMode,
    development_epoch: u64,
}

impl core::fmt::Debug for ServiceIdentity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // SEAM-13 INV-ID-14: no key material
        f.debug_struct("ServiceIdentity")
            .field("trust_domain", &self.bundle.trust_domain())
            .field("bundle_generation", &self.bundle.generation())
            .field("certificates", &self.chain.len())
            .field("admission_generation", &self.admission_generation)
            .finish_non_exhaustive()
    }
}

impl ServiceIdentity {
    /// The verified bundle.
    pub fn bundle(&self) -> &VerifiedTrustBundle {
        &self.bundle
    }
    /// The chain, DER, leaf first.
    pub fn chain(&self) -> &[Vec<u8>] {
        &self.chain
    }
    /// The role key store holding the leaf's key.
    pub fn keystore(&self) -> &FileKeyStore {
        &self.keystore
    }
    /// The leaf key's name in [`ServiceIdentity::keystore`].
    pub fn key_name(&self) -> &str {
        &self.key_name
    }
    /// The decision's bytes, as a HELLO carries them.
    pub fn admission_result(&self) -> &[u8] {
        &self.admission_result
    }
    /// The decision's `admission_id`.
    pub fn admission_id(&self) -> [u8; 16] {
        self.admission_id
    }
    /// The decision's generation.
    pub fn admission_generation(&self) -> u64 {
        self.admission_generation
    }
    /// The node the leaf and the decision name.
    pub fn node_id(&self) -> NodeId {
        self.node_id
    }
    /// The role the leaf and the decision name: the role [`load`] was asked to verify, never read from a caller after.
    pub fn role(&self) -> ServiceRole {
        self.role
    }
    /// The device decision the service decision derives from.
    pub fn device_admission(&self) -> [u8; 16] {
        self.device_admission
    }
    /// The leaf's serial number content octets (a ring envelope's recipient, SEAM-13 §3.19 rule 2).
    pub fn leaf_serial(&self) -> &[u8] {
        &self.leaf_serial
    }
    /// The SPKI digest the decision binds.
    pub fn service_key_spki_sha256(&self) -> [u8; 32] {
        self.service_key_spki_sha256
    }
    /// The verified decision's mode (key 20): development only in a `dev-*` trust domain (SEAM-13 INV-ID-17).
    pub fn mode(&self) -> DecisionMode {
        self.mode
    }
    /// The verified decision's `development_epoch` (key 38).
    pub fn development_epoch(&self) -> u64 {
        self.development_epoch
    }
}

/// Reads `path` as a regular file (never through a symlink) of at most `cap` bytes.
pub(crate) fn read_regular(
    path: &Path,
    cap: u64,
    input: &'static str,
) -> Result<Vec<u8>, LoadError> {
    let m = fs::symlink_metadata(path).map_err(|e| refused(input, e, IdCode::CertChainInvalid))?;
    if !m.file_type().is_file() {
        return Err(refused(
            input,
            "not a regular file",
            IdCode::CertChainInvalid,
        ));
    }
    if m.len() > cap {
        return Err(refused(input, "too large", IdCode::CertChainInvalid));
    }
    let mut out = Vec::new();
    fs::File::open(path)
        .and_then(|f| f.take(cap.saturating_add(1)).read_to_end(&mut out))
        .map_err(|e| refused(input, e, IdCode::CertChainInvalid))?;
    if u64::try_from(out.len()).unwrap_or(u64::MAX) > cap {
        return Err(refused(input, "too large", IdCode::CertChainInvalid));
    }
    Ok(out)
}

/// Loads and checks `role`'s identity from `src` at the caller's trusted time `now_ms` (module docs).
///
/// # Errors
/// [`LoadError`] for the first check that fails.
pub fn load(
    src: &ServiceIdentitySource,
    role: ServiceRole,
    now_ms: u64,
) -> Result<ServiceIdentity, LoadError> {
    load_inner(src, role, now_ms, None)
}

/// [`load`] with the decision's bytes given (WP-D3-17 L2a: a decision the agent served over `agent.svcadmit.local`)
/// in place of the file `src.admission_result`, held to the same cap and every same check; nothing is written or read
/// for the decision.
///
/// # Errors
/// [`LoadError`] for the first check that fails.
pub fn load_with_decision(
    src: &ServiceIdentitySource,
    role: ServiceRole,
    now_ms: u64,
    decision: &[u8],
) -> Result<ServiceIdentity, LoadError> {
    load_inner(src, role, now_ms, Some(decision))
}

fn load_inner(
    src: &ServiceIdentitySource,
    role: ServiceRole,
    now_ms: u64,
    served: Option<&[u8]>,
) -> Result<ServiceIdentity, LoadError> {
    let cap = u64::try_from(TRUST_BUNDLE_CAP).unwrap_or(u64::MAX);
    let bundle_bytes = read_regular(&src.trust_bundle, cap, "trust_bundle")?;
    // SEAM-13 INV-ID-56: the product trust root is the signed bundle under the pinned root, never an unsigned file
    let bundle = verify_trust_bundle(&bundle_bytes, &src.root_spki_sha256)
        .map_err(|e| refused("trust_bundle", &e, e.id_code()))?;
    // SEAM-13 INV-ID-12: a bundle below the held generation is a rollback
    if bundle.generation() < src.min_bundle_generation {
        return Err(refused(
            "trust_bundle",
            format!(
                "generation {} is below the held {}",
                bundle.generation(),
                src.min_bundle_generation
            ),
            IdCode::FloorRollback,
        ));
    }
    let pem = read_regular(&src.service_cert_chain, MAX_CHAIN_PEM, "service_cert_chain")?;
    let chain: Vec<CertificateDer<'static>> =
        pem_certificates(&pem).map_err(|c| refused("service_cert_chain", "no certificate", c))?;
    let anchors = bundle
        .plane_anchors(Plane::Svc)
        .map_err(|c| refused("trust_bundle", "no usable svc plane", c))?;
    let now = UnixTime::since_unix_epoch(core::time::Duration::from_millis(now_ms));
    // SEAM-13 INV-ID-57: the service's own chain reaches the bundle's svc plane
    let leaf = verify_chain_to_bundle(&chain, &anchors, now, webpki::KeyUsage::client_auth())
        .map_err(|c| {
            refused(
                "service_cert_chain",
                "does not verify to the bundle's svc plane",
                c,
            )
        })?;
    let leaf = leaf.as_ref().to_vec();
    let leaf_serial = crate::cert::leaf_serial(&leaf).ok_or_else(|| {
        refused(
            "service_cert_chain",
            "leaf serial",
            IdCode::CertChainInvalid,
        )
    })?;
    let uri = names::svc_uri_of(&leaf)
        .map_err(|c| refused("service_cert_chain", "leaf identity URI", c))?;
    if uri.trust_domain() != bundle.trust_domain()
        || *uri.cluster().as_bytes() != bundle.cluster_id()
    {
        return Err(refused(
            "service_cert_chain",
            "leaf names another trust domain or cluster than the bundle",
            IdCode::TrustDomainMismatch,
        ));
    }
    if uri.role() != role {
        return Err(refused(
            "service_cert_chain",
            "leaf names another role",
            IdCode::RoleMismatch,
        ));
    }
    let keystore = FileKeyStore::open(&src.key_store)
        .map_err(|e| refused("key_store", e, IdCode::KeyPossessionFailed))?;
    let key_spki = keystore
        .public_key_spki(&src.key_name)
        .map_err(|e| refused("key_store", e, IdCode::KeyPossessionFailed))?;
    // SEAM-13 INV-ID-57: A4, the proof key, the leaf and the decision bind the same key
    if leaf_spki(&leaf).as_deref() != Some(key_spki.as_slice()) {
        return Err(refused(
            "key_store",
            "its key is not the service certificate's",
            IdCode::KeyPossessionFailed,
        ));
    }
    let decision_cap = u64::try_from(nv_stx_dcbor::DECISION_CAP).unwrap_or(u64::MAX);
    let admission_result = match served {
        None => read_regular(&src.admission_result, decision_cap, "admission_result")?,
        Some(b) if u64::try_from(b.len()).unwrap_or(u64::MAX) <= decision_cap => b.to_vec(),
        Some(_) => {
            return Err(refused(
                "admission_result",
                "too large",
                IdCode::AdmissionMissing,
            ));
        }
    };
    let keys = bundle.member_keys(Capability::AdmissionSign);
    let never = |_: &[u8; 16], _: u64| false;
    let ctx = VerifyContext {
        trust_domain: bundle.trust_domain(),
        cluster_id: bundle.cluster_id(),
        audience: SERVICE_AUDIENCE,
        expected_kind: DecisionKind::Service,
        now_ms,
        member_keys: &keys,
        // SEAM-13 INV-ID-17: a development decision is accepted only in a dev-* domain
        require_production: !names::is_dev_trust_domain(bundle.trust_domain()),
        is_revoked: &never,
        presented_spki_sha256: leaf_spki_sha256(&leaf),
    };
    let v = verify_decision(&admission_result, &ctx)
        .map_err(|e| refused("admission_result", format!("{e:?}"), e.code()))?;
    let Some(svc) = v
        .decision
        .service
        .as_ref()
        .filter(|s| s.role == u64::from(role.code()))
    else {
        return Err(refused(
            "admission_result",
            "not a decision for this role",
            IdCode::RoleMismatch,
        ));
    };
    let c = &v.decision.common;
    if c.node_id != *uri.node().as_bytes() {
        return Err(refused(
            "admission_result",
            "names another node than the certificate",
            IdCode::DeviceAssociationMismatch,
        ));
    }
    let (device_admission, service_key_spki_sha256) =
        (svc.device_decision.0, svc.service_key_spki_sha256);
    let (admission_id, admission_generation) = (c.admission_id, c.generation);
    let (mode, development_epoch) = (c.mode, svc.development_epoch);
    drop(keys);
    let node_id = uri.node();
    Ok(ServiceIdentity {
        mode,
        development_epoch,
        chain: chain.iter().map(|c| c.as_ref().to_vec()).collect(),
        bundle,
        keystore,
        key_name: src.key_name.clone(),
        admission_result,
        admission_id,
        admission_generation,
        node_id,
        role,
        device_admission,
        service_key_spki_sha256,
        leaf_serial,
    })
}

/// Installs the ring envelope at `path` for this identity (SEAM-13 §3.19; P9r 9r-2): the file is read under the
/// identity files' rules (regular, never a symlink, at most `secrets::RING_CAP` bytes); the envelope must verify under
/// the identity's bundle, be addressed to its leaf serial and open with key `ring_key_name` of its key store, which is
/// never the service key (INV-ID-50: the ring-recipient key opens ring envelopes and does nothing else); and it is
/// installed against the persisted floor ([`crate::secrets::install_ring`]). `now_ms` is the caller's trusted time.
///
/// # Errors
/// [`crate::secrets::RingError`]: `Malformed` for an unreadable file or a ring key that is the service key; every
/// refusal of [`crate::secrets::install_ring`].
pub fn install_ring_file(
    identity: &ServiceIdentity,
    path: &Path,
    ring_key_name: &str,
    purpose: crate::secrets::RingPurpose,
    scope: crate::secrets::RingScope,
    now_ms: u64,
) -> Result<crate::secrets::RingInstall, crate::secrets::RingError> {
    use crate::secrets::{RingError, RingRecipient, install_ring};
    // SEAM-13 INV-ID-50: one key per purpose; the svc key never opens a ring
    if ring_key_name == identity.key_name {
        return Err(RingError::Malformed("the ring key is the service key"));
    }
    let cap = u64::try_from(crate::secrets::RING_CAP).unwrap_or(u64::MAX);
    let bytes = read_regular(path, cap, "secret_rings")
        .map_err(|_| RingError::Malformed("ring file is not a regular file within the cap"))?;
    let recipient = RingRecipient {
        store: &identity.keystore,
        key_name: ring_key_name,
        leaf_serial: &identity.leaf_serial,
    };
    install_ring(&bytes, &identity.bundle, &recipient, purpose, scope, now_ms)
}
