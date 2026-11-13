//! The development root (SEAM-13 OD-ID-17 (c); S1.8 task 5, the SEAM-13 owner's rulings Q1-Q5 of 7 November 2026).
//!
//! A single-card development domain has no verifier that may approve its own card, so the card generates a
//! development root at mode entry and destroys it at exit. The root issues `dev-<id>` leaves only; nothing it issues
//! is valid in `prod` (SEAM-13 INV-ID-17), and it makes no device decision.
//!
//! * **Form (Q1).** A P-256 self-signed CA, pathLen 0, keyCertSign, CN `nv-stx development root`, valid from creation
//!   − 300 s for [`ROOT_LIFETIME_S`]. Its key is a [`FileKeyStore`] key (`root.p8`, PKCS#8, 0600) in a directory
//!   private to the process uid (0700); the certificate (`root.der`) and the metadata (`root.meta`, the trust domain and
//!   `notAfter`) sit beside it, 0600. The metadata is written last and unlinked first, so a crash leaves either a
//!   whole root or a partial one [`DevRoot::load`] refuses, never a root that loads with the wrong certificate.
//! * **Trust domain (Q2).** `dev-<16 lowercase hex>` from the CSPRNG, new at every [`DevRoot::create`], so a re-entry
//!   gets a new domain; it is checked with `names::is_dev_trust_domain`, the one implementation of the §3.12 rule.
//! * **Proof of possession without a CSR (Q3 (d)).** INV-ID-32 stays as written: nothing here parses a CSR or any
//!   other caller-supplied ASN.1. The caller gives a bare P-256 point (65 bytes, `0x04` prefix) and an ECDSA
//!   P-256 SHA-256 signature, **ASN.1 DER** (`ECDSA_P256_SHA256_ASN1`, the form `ServiceKeyStore::sign` produces, so a
//!   role's key store signs the proof with no conversion), over [`pop_message`]:
//!   `"nv-stx/dev-root-pop/v1" ‖ trust domain ‖ NodeId (16 bytes) ‖ role token ‖ nonce (32 bytes)`. The trust domain
//!   is the whole `dev-<id>` text (20 bytes) and the role token the §3.12 one (`names::role_token`); every field but
//!   the role token has a fixed length, so the concatenation is unambiguous. The nonce comes from [`DevRoot::nonce`]
//!   and is spent by the first [`DevRoot::issue`] that names it, whatever its outcome.
//! * **The leaf (Q4 (a)).** Built by the issuer from `(node, role)` alone: SAN URI 1
//!   `nvstx://dev-<id>/cl_<node bits>/node/<node>/role/<role>` and no URI 2, where the cluster is the `ClusterId`
//!   carrying the `NodeId`'s bits (through `TypedId::from_bytes`, the public decoding constructor, never a mint);
//!   BasicConstraints CA=false; KU digitalSignature; EKU serverAuth and clientAuth; ECDSA P-256 SHA-256; valid from
//!   issue − 300 s to `min(root notAfter, issue + 24 h)`. Roles: [`DEV_ROOT_ROLES`] only.
//! * **Service admission (WP-D3-17 slice 2).** [`DevRoot::issue_admitted`] issues the same leaf for a service the
//!   development verifier admitted, against a proof of possession over [`svc_pop_message`] (bound to the device
//!   decision, no nonce); this module still parses no CSR (INV-ID-32).
//! * **Keys (INV-ID-14).** The root key never leaves the store (every signature is `ServiceKeyStore::sign`), and the
//!   store zeroizes each in-memory copy of the PKCS#8 document; no `Debug` output carries key bytes.
//! * **Time.** Every time is the caller's ([`IssueTime`]); nothing here reads a clock.

use core::fmt;
use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use nv_stx_types::ServiceRole;
use nv_stx_types::id::{ClusterId, NodeId};
use rcgen::string::Ia5String;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyIdMethod, KeyUsagePurpose, SanType,
};
use rustls::pki_types::CertificateDer;

use super::{CertError, IssueTime, KeyStoreSigner, P256Public, SKEW_S, serial, set_validity};
use crate::keystore::{FileKeyStore, KeyStoreError, ServiceKeyStore, check_owned_by_process};
use crate::names::{DEV_TRUST_DOMAIN_PREFIX, is_dev_trust_domain, parse_svc_uri, role_token};

/// The domain-separation label of the proof of possession (Q3).
pub const POP_LABEL: &[u8] = b"nv-stx/dev-root-pop/v1";
/// The root certificate's common name (Q1).
pub const ROOT_COMMON_NAME: &str = "nv-stx development root";
/// The root's lifetime from creation: one year. The root is destroyed at disable, so this bounds only a development
/// state left in place longer; a leaf never outlives it.
pub const ROOT_LIFETIME_S: u64 = 365 * 86_400;
/// A leaf's longest lifetime from issue (Q4): 24 hours.
pub const LEAF_LIFETIME_S: u64 = 86_400;
/// The lifetime of a leaf [`DevRoot::issue_admitted`] issues beside a service decision (WP-D3-17 L2a, operator ruling
/// q122): the longest service decision (`decision::ttl::SERVICE_TTL_MAX_MS`, 72 h), so the decision's `not_after`, which
/// never exceeds its leaf's, is its TTL.
pub const ADMITTED_LEAF_LIFETIME_S: u64 = crate::decision::ttl::SERVICE_TTL_MAX_MS / 1000;
/// The nonce length (Q3).
pub const NONCE_LEN: usize = 32;
/// Nonces outstanding at once; a new nonce beyond this evicts the oldest, which can then no longer be spent.
pub const MAX_OUTSTANDING_NONCES: usize = 64;
/// An uncompressed P-256 point: `0x04 ‖ x ‖ y`.
pub const P256_POINT_LEN: usize = 65;
/// The random part of the trust domain, in lowercase hex digits (Q2).
pub const DEV_ID_HEX_LEN: usize = 16;
/// The roles the development root issues for (Q3). `Verifier` (S4.17, WP-D3-17 slice 1): the development verifier's
/// `verifier.api` server leaf (SEAM-13 §3.13 "`svc` leaf `verifier`"), issued by this root, never by the verifier's
/// own signer (INV-ID-41). `Agent` (WP-D3-17 slice 2, XO ruling (i)): the card agent's `svc` leaf at mode entry, the
/// identity the development verifier accepts for `RequestServiceAdmission` (an `MK` session may not, INV-ID-44).
/// `Kms` (WP-D3-15 task 0, OD-ID-17 (c)): the development KMS's leaf, which the verifier's service admission issues
/// through [`DevRoot::issue_admitted`] once WP-D3-17 task 3 takes over.
pub const DEV_ROOT_ROLES: [ServiceRole; 7] = [
    ServiceRole::Lb,
    ServiceRole::Storage,
    ServiceRole::MetadataTikv,
    ServiceRole::MetadataPd,
    ServiceRole::Verifier,
    ServiceRole::Agent,
    ServiceRole::Kms,
];

/// The domain-separation label of a service admission's proof of possession (WP-D3-17 slice 2).
pub const SVC_POP_LABEL: &[u8] = b"nv-stx/svc-admission-pop/v1";

/// The root key's name in its [`FileKeyStore`] (file `root.p8`).
const ROOT_KEY: &str = "root";
/// The root certificate, DER.
const CERT_FILE: &str = "root.der";
/// The root's metadata, the commit marker.
const META_FILE: &str = "root.meta";
/// The key file [`FileKeyStore`] writes for [`ROOT_KEY`].
const KEY_FILE: &str = "root.p8";
/// The metadata's first line.
const META_SCHEMA: &str = "nv-stx.dev-root.v1";
/// Largest certificate file read back.
const MAX_CERT_FILE_BYTES: u64 = 4096;
/// Largest metadata file read back.
const MAX_META_FILE_BYTES: u64 = 256;

/// Why the development root could not be created, loaded, destroyed or used.
#[derive(Debug)]
#[non_exhaustive]
pub enum DevRootError {
    /// No root in the store (none of its files exists).
    Missing,
    /// A partial or damaged root: some files exist, or one does not read back as this module wrote it. Never repaired.
    Corrupt(&'static str),
    /// The key store refused (permissions, owner, a malformed key) or failed.
    KeyStore(KeyStoreError),
    /// The certificate could not be built or signed.
    Cert(CertError),
    /// A filesystem operation failed.
    Io(io::Error),
    /// The CSPRNG failed.
    Random,
    /// The issue time is at or after the root's `notAfter`.
    RootExpired,
    /// A role outside [`DEV_ROOT_ROLES`].
    RoleNotAllowed(ServiceRole),
    /// The public key is not 65 bytes starting with `0x04`.
    KeyFormat,
    /// The public key is not a point on P-256 (aws-lc-rs refuses it).
    KeyNotOnCurve,
    /// The nonce was never issued by this root, was already spent, or was evicted.
    NonceUnknown,
    /// The proof of possession does not verify with the public key over [`pop_message`].
    PopInvalid,
}

impl fmt::Display for DevRootError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DevRootError::Missing => f.write_str("no development root in the store"),
            DevRootError::Corrupt(why) => write!(f, "the development root is damaged: {why}"),
            DevRootError::KeyStore(e) => write!(f, "development root key store: {e}"),
            DevRootError::Cert(e) => write!(f, "development root certificate: {e}"),
            DevRootError::Io(e) => write!(f, "development root store I/O: {e}"),
            DevRootError::Random => f.write_str("system CSPRNG failed"),
            DevRootError::RootExpired => f.write_str("the development root has expired"),
            DevRootError::RoleNotAllowed(r) => {
                write!(
                    f,
                    "the development root does not issue for role {}",
                    role_token(*r)
                )
            }
            DevRootError::KeyFormat => {
                f.write_str("the public key is not a 65-byte uncompressed P-256 point")
            }
            DevRootError::KeyNotOnCurve => f.write_str("the public key is not a P-256 point"),
            DevRootError::NonceUnknown => f.write_str("unknown, spent or evicted nonce"),
            DevRootError::PopInvalid => f.write_str("the proof of possession does not verify"),
        }
    }
}

impl std::error::Error for DevRootError {}

impl From<KeyStoreError> for DevRootError {
    fn from(e: KeyStoreError) -> Self {
        DevRootError::KeyStore(e)
    }
}

impl From<CertError> for DevRootError {
    fn from(e: CertError) -> Self {
        DevRootError::Cert(e)
    }
}

impl From<io::Error> for DevRootError {
    fn from(e: io::Error) -> Self {
        DevRootError::Io(e)
    }
}

/// A leaf the development root issued.
#[derive(Clone)]
pub struct DevLeaf {
    /// The leaf certificate, DER.
    pub cert_der: CertificateDer<'static>,
    /// Its SAN URI 1, as written into the certificate.
    pub uri: String,
    /// Its `notAfter`, Unix seconds.
    pub not_after: u64,
    /// Its serial number's content octets (a service decision's key 34 `cert_serial`).
    pub serial: Vec<u8>,
}

impl fmt::Debug for DevLeaf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DevLeaf")
            .field("uri", &self.uri)
            .field("not_after", &self.not_after)
            .finish_non_exhaustive()
    }
}

/// A card agent's `agent` identity from [`DevRoot::issue_agent_identity`]: the leaf and its PKCS#8 private key.
pub struct AgentIdentity {
    leaf: DevLeaf,
    pkcs8: crate::keystore::Zeroizing<Vec<u8>>,
}

impl AgentIdentity {
    /// The `agent` leaf.
    pub fn leaf(&self) -> &DevLeaf {
        &self.leaf
    }

    /// The leaf's private key, PKCS#8 DER, for the agent's TLS client identity only (never logged or exported,
    /// SEAM-13 INV-ID-14).
    pub fn private_key_pkcs8(&self) -> &[u8] {
        &self.pkcs8
    }

    /// SHA-256 of the leaf certificate's DER, lowercase hex (what the agent logs at issuance).
    pub fn fingerprint_hex(&self) -> String {
        lower_hex(digest(&SHA256, self.leaf.cert_der.as_ref()).as_ref())
    }
}

impl fmt::Debug for AgentIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-13 INV-ID-14: no key bytes
        f.debug_struct("AgentIdentity")
            .field("leaf", &self.leaf)
            .finish_non_exhaustive()
    }
}

/// The development root of one development entry (module doc).
pub struct DevRoot {
    store: FileKeyStore,
    trust_domain: String,
    cert_der: Vec<u8>,
    not_after: u64,
    fingerprint: [u8; 32],
    nonces: Mutex<VecDeque<[u8; NONCE_LEN]>>,
}

impl fmt::Debug for DevRoot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-13 INV-ID-14: the location, the domain and the certificate's fingerprint only, never key bytes
        f.debug_struct("DevRoot")
            .field("store", &self.store)
            .field("trust_domain", &self.trust_domain)
            .field("sha256", &self.fingerprint_hex())
            .field("not_after", &self.not_after)
            .finish_non_exhaustive()
    }
}

/// Lowercase hex.
fn lower_hex(b: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len().saturating_mul(2));
    for byte in b {
        s.push(char::from(DIGITS[usize::from(byte >> 4)]));
        s.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    s
}

/// Whether `td` is a trust domain [`DevRoot::create`] writes: `dev-` and exactly [`DEV_ID_HEX_LEN`] lowercase hex
/// digits, inside the §3.12 dev-domain grammar.
fn is_generated_domain(td: &str) -> bool {
    is_dev_trust_domain(td)
        && td.strip_prefix(DEV_TRUST_DOMAIN_PREFIX).is_some_and(|id| {
            id.len() == DEV_ID_HEX_LEN
                && id
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
}

/// The message the proof of possession signs (Q3; module doc): `POP_LABEL ‖ trust_domain ‖ node (16 bytes) ‖
/// role token ‖ nonce`.
pub fn pop_message(
    trust_domain: &str,
    node: &NodeId,
    role: ServiceRole,
    nonce: &[u8; NONCE_LEN],
) -> Vec<u8> {
    let role = role_token(role).as_bytes();
    let mut m =
        Vec::with_capacity(POP_LABEL.len() + trust_domain.len() + 16 + role.len() + NONCE_LEN);
    m.extend_from_slice(POP_LABEL);
    m.extend_from_slice(trust_domain.as_bytes());
    m.extend_from_slice(node.as_bytes());
    m.extend_from_slice(role);
    m.extend_from_slice(nonce);
    m
}

/// What a service key signs to prove possession in a service admission (WP-D3-17 slice 2): `SVC_POP_LABEL ‖ 0x00 ‖
/// trust domain ‖ 0x00 ‖ NodeId (16) ‖ device AdmissionId (16) ‖ be64(config_generation) ‖ role token`. The trust
/// domain carries no NUL, every other field but the trailing role token has a fixed length, so the concatenation is
/// unambiguous. It carries no nonce: a replayed proof can only re-certify the same key for the same node, role and
/// device decision, which only its holder can use.
pub fn svc_pop_message(
    trust_domain: &str,
    node: &NodeId,
    role: ServiceRole,
    device_admission: &[u8; 16],
    config_generation: u64,
) -> Vec<u8> {
    let role = role_token(role).as_bytes();
    let mut m = Vec::with_capacity(SVC_POP_LABEL.len() + trust_domain.len() + 42 + role.len());
    m.extend_from_slice(SVC_POP_LABEL);
    m.push(0);
    m.extend_from_slice(trust_domain.as_bytes());
    m.push(0);
    m.extend_from_slice(node.as_bytes());
    m.extend_from_slice(device_admission);
    m.extend_from_slice(&config_generation.to_be_bytes());
    m.extend_from_slice(role);
    m
}

/// The `ClusterId` of a development leaf: the `NodeId`'s 128 bits, through the public decoding constructor (Q4; not a
/// mint, SEAM-01 `[mint]` is not involved).
pub fn dev_cluster(node: &NodeId) -> Result<ClusterId, DevRootError> {
    // a NodeId is never all-zero, so this never fails; the error is still typed rather than unwrapped
    ClusterId::from_bytes(*node.as_bytes()).map_err(|_| DevRootError::Corrupt("node id"))
}

/// SAN URI 1 of a development leaf (Q4): `nvstx://<trust_domain>/<cluster>/node/<node>/role/<role>`.
pub fn dev_svc_uri(
    trust_domain: &str,
    node: &NodeId,
    role: ServiceRole,
) -> Result<String, DevRootError> {
    let cluster = dev_cluster(node)?;
    Ok(format!(
        "nvstx://{trust_domain}/{cluster}/node/{node}/role/{}",
        role_token(role)
    ))
}

/// The root CA's issuer parameters: the subject and key-identifier method every certificate it signs names. They are
/// the same at creation and after a reload, so a reloaded root issues leaves that chain to the stored certificate.
fn root_params() -> CertificateParams {
    let mut p = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, ROOT_COMMON_NAME);
    p.distinguished_name = dn;
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    p.extended_key_usages = Vec::new();
    p.key_identifier_method = KeyIdMethod::Sha256;
    p
}

/// The checks both issue paths run first: the role is one of [`DEV_ROOT_ROLES`], the key is a 65-byte uncompressed
/// point and aws-lc-rs accepts it on P-256.
fn checked_key(
    public_key: &[u8],
    role: ServiceRole,
) -> Result<aws_lc_rs::signature::ParsedPublicKey, DevRootError> {
    // SEAM-13 OD-ID-17: the development root issues only the roles of a development card, the development verifier's
    // listener leaf and the leaves its service admission grants
    if !DEV_ROOT_ROLES.contains(&role) {
        return Err(DevRootError::RoleNotAllowed(role));
    }
    if public_key.len() != P256_POINT_LEN || public_key.first() != Some(&0x04) {
        return Err(DevRootError::KeyFormat);
    }
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, public_key)
        .parse()
        .map_err(|_| DevRootError::KeyNotOnCurve)
}

/// Reads a file of the root: a regular file owned by the process uid, mode 0600, at most `max` bytes.
fn read_private(path: &Path, max: u64) -> Result<Vec<u8>, DevRootError> {
    let m = fs::symlink_metadata(path)?;
    // SEAM-13 INV-ID-14: a root file that is not private is refused, never repaired or read
    if !m.file_type().is_file() {
        return Err(DevRootError::Corrupt("a root file is not a regular file"));
    }
    check_owned_by_process(&m)?;
    if m.permissions().mode() & 0o777 != 0o600 {
        return Err(DevRootError::KeyStore(KeyStoreError::Insecure(format!(
            "{} is not mode 0600",
            path.display()
        ))));
    }
    if m.len() > max {
        return Err(DevRootError::Corrupt("a root file is too large"));
    }
    Ok(fs::read(path)?)
}

/// Writes `bytes` as a new 0600 file `name` in `dir`: an `O_EXCL` temporary, `fsync`, then a no-replace link.
fn write_new(dir: &Path, name: &str, bytes: &[u8]) -> Result<(), DevRootError> {
    let tmp = dir.join(format!(".{name}.tmp-{}", std::process::id()));
    let written = (|| -> Result<(), DevRootError> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        fs::hard_link(&tmp, dir.join(name))?;
        Ok(())
    })();
    // the temporary is only a staging link; a failed removal leaves a stray file the next destroy removes
    let _ = fs::remove_file(&tmp);
    written
}

fn sync_dir(dir: &Path) -> Result<(), DevRootError> {
    File::open(dir)?.sync_all()?;
    Ok(())
}

/// The store directory, created (0700, and its missing parents 0700) when absent.
fn open_or_create_store(dir: &Path) -> Result<FileKeyStore, DevRootError> {
    match fs::symlink_metadata(dir) {
        Ok(_) => Ok(FileKeyStore::open(dir)?),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if let Some(parent) = dir.parent() {
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(parent)?;
            }
            Ok(FileKeyStore::create(dir)?)
        }
        Err(e) => Err(e.into()),
    }
}

impl DevRoot {
    /// Creates the root of a new development entry in `dir` (Q1, Q2): any earlier root's files are destroyed first,
    /// then a fresh key, a fresh `dev-<id>` trust domain, the self-signed CA valid `[now − 300 s, now + 1 year]`, and
    /// the metadata last. The result is read back through [`DevRoot::load`], so a created root is exactly what a
    /// restart loads.
    ///
    /// # Errors
    /// [`DevRootError`]; a failure part-way leaves a partial root that [`DevRoot::load`] refuses and
    /// [`DevRoot::destroy`] removes.
    pub fn create(dir: &Path, now: IssueTime) -> Result<Self, DevRootError> {
        // SEAM-13 OD-ID-17: a re-entry never reuses an earlier entry's root or domain; the destroy removes the store
        // directory too, so the store is opened (created 0700) after it. An existing path is first opened as a store,
        // so one that cannot be (not a directory, wrong owner or mode) fails as it always did: a store that cannot be
        // created, never a destroy of whatever is there
        if fs::symlink_metadata(dir).is_ok() {
            drop(FileKeyStore::open(dir)?);
        }
        Self::destroy(dir)?;
        let store = open_or_create_store(dir)?;
        let mut id = [0u8; DEV_ID_HEX_LEN / 2];
        SystemRandom::new()
            .fill(&mut id)
            .map_err(|_| DevRootError::Random)?;
        let trust_domain = format!("{DEV_TRUST_DOMAIN_PREFIX}{}", lower_hex(&id));
        if !is_generated_domain(&trust_domain) {
            return Err(DevRootError::Corrupt("generated trust domain"));
        }
        let not_before = now.0.checked_sub(SKEW_S).ok_or(CertError::TimeOutOfRange)?;
        let not_after = now
            .0
            .checked_add(ROOT_LIFETIME_S)
            .ok_or(CertError::TimeOutOfRange)?;
        // SEAM-13 INV-ID-14: the root key is generated inside the store and only its public key comes out
        store.generate(ROOT_KEY)?;
        let mut params = root_params();
        set_validity(&mut params, not_before, not_after)?;
        params.serial_number = Some(serial()?);
        let signer = KeyStoreSigner::new(&store, ROOT_KEY)?;
        let cert = params
            .self_signed(&signer)
            .map_err(|e| CertError::Encode(e.to_string()))?;
        write_new(dir, CERT_FILE, cert.der())?;
        let meta = format!("{META_SCHEMA}\ntrust_domain={trust_domain}\nnot_after={not_after}\n");
        write_new(dir, META_FILE, meta.as_bytes())?;
        sync_dir(dir)?;
        Self::load(dir)
    }

    /// Loads the root a restart finds in `dir`: the key through [`FileKeyStore`] (0700 directory, 0600 key, owner the
    /// process uid), the certificate and the metadata under the same rules, the trust domain in the generated form,
    /// and the certificate's public key equal to the key's.
    ///
    /// # Errors
    /// [`DevRootError::Missing`] when none of the root's files exists (or the directory does not);
    /// [`DevRootError::Corrupt`] for a partial or damaged root; the key store's refusals.
    pub fn load(dir: &Path) -> Result<Self, DevRootError> {
        match fs::symlink_metadata(dir) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(DevRootError::Missing),
            Err(e) => return Err(e.into()),
            Ok(_) => {}
        }
        let present = [KEY_FILE, CERT_FILE, META_FILE]
            .iter()
            .filter(|f| fs::symlink_metadata(dir.join(f)).is_ok())
            .count();
        if present == 0 {
            return Err(DevRootError::Missing);
        }
        if present != 3 {
            return Err(DevRootError::Corrupt("a partial root"));
        }
        let store = FileKeyStore::open(dir)?;
        let meta = read_private(&dir.join(META_FILE), MAX_META_FILE_BYTES)?;
        let meta = core::str::from_utf8(&meta).map_err(|_| DevRootError::Corrupt("metadata"))?;
        let mut lines = meta.split('\n');
        let (Some(schema), Some(td), Some(na), Some(""), None) = (
            lines.next(),
            lines.next().and_then(|l| l.strip_prefix("trust_domain=")),
            lines.next().and_then(|l| l.strip_prefix("not_after=")),
            lines.next(),
            lines.next(),
        ) else {
            return Err(DevRootError::Corrupt("metadata"));
        };
        if schema != META_SCHEMA || !is_generated_domain(td) {
            return Err(DevRootError::Corrupt("metadata"));
        }
        if na.is_empty() || na.starts_with('0') || !na.bytes().all(|b| b.is_ascii_digit()) {
            return Err(DevRootError::Corrupt("metadata"));
        }
        let not_after: u64 = na.parse().map_err(|_| DevRootError::Corrupt("metadata"))?;
        let cert_der = read_private(&dir.join(CERT_FILE), MAX_CERT_FILE_BYTES)?;
        let spki = store.public_key_spki(ROOT_KEY)?;
        {
            let der = CertificateDer::from(cert_der.as_slice());
            let anchor = webpki::anchor_from_trusted_cert(&der)
                .map_err(|_| DevRootError::Corrupt("certificate"))?;
            // webpki keeps the SubjectPublicKeyInfo value without its SEQUENCE header (two bytes for P-256)
            if spki.get(2..) != Some(anchor.subject_public_key_info.as_ref()) {
                return Err(DevRootError::Corrupt("certificate and key differ"));
            }
        }
        let mut fingerprint = [0u8; 32];
        fingerprint.copy_from_slice(digest(&SHA256, &cert_der).as_ref());
        Ok(Self {
            store,
            trust_domain: td.to_owned(),
            cert_der,
            not_after,
            fingerprint,
            nonces: Mutex::new(VecDeque::with_capacity(MAX_OUTSTANDING_NONCES)),
        })
    }

    /// Destroys the root in `dir` (Q1; the SEAM-13 owner's removal sequence of 7 November 2026): the metadata is
    /// unlinked first (so no partial state ever loads), then every other file of the directory (the certificate, the
    /// key and any stale temporary), then the directory itself is removed and its parent `fsync`ed, so the store
    /// exists only while a root does (SEAM-19 §3.9: development state exists only in development mode). Idempotent:
    /// a missing directory or file is nothing to do. Returns how many files were removed.
    ///
    /// # Errors
    /// [`DevRootError::Corrupt`] when `dir` is not a real directory (a symlink is refused, never followed); the I/O
    /// error of an unlink, of the `rmdir` (a subdirectory left inside makes it fail, closed) or of the parent `fsync`.
    pub fn destroy(dir: &Path) -> Result<usize, DevRootError> {
        let m = match fs::symlink_metadata(dir) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(e.into()),
        };
        if !m.file_type().is_dir() {
            return Err(DevRootError::Corrupt("the root store is not a directory"));
        }
        let mut removed = 0usize;
        let mut unlink = |p: PathBuf| -> Result<(), DevRootError> {
            match fs::remove_file(&p) {
                Ok(()) => {
                    removed = removed.saturating_add(1);
                    Ok(())
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e.into()),
            }
        };
        // SEAM-13 OD-ID-17: the commit marker goes first, so an interrupted destroy never leaves a loadable root
        unlink(dir.join(META_FILE))?;
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                unlink(entry.path())?;
            }
        }
        sync_dir(dir)?;
        fs::remove_dir(dir)?;
        if let Some(parent) = dir.parent() {
            sync_dir(parent)?;
        }
        Ok(removed)
    }

    /// The trust domain, `dev-<16 lowercase hex>`.
    pub fn trust_domain(&self) -> &str {
        &self.trust_domain
    }

    /// The root certificate (a trust anchor for this development domain).
    pub fn certificate(&self) -> CertificateDer<'static> {
        CertificateDer::from(self.cert_der.clone())
    }

    /// The SHA-256 of the root certificate's DER.
    pub fn fingerprint_sha256(&self) -> [u8; 32] {
        self.fingerprint
    }

    /// [`DevRoot::fingerprint_sha256`] as lowercase hex.
    pub fn fingerprint_hex(&self) -> String {
        lower_hex(&self.fingerprint)
    }

    /// The root's `notAfter`, Unix seconds.
    pub fn not_after(&self) -> u64 {
        self.not_after
    }

    /// A fresh nonce for one proof of possession (Q3). At most [`MAX_OUTSTANDING_NONCES`] are outstanding; a new one
    /// evicts the oldest. Nonces live in memory only, so a restart invalidates every outstanding one.
    ///
    /// # Errors
    /// [`DevRootError::Random`] when the CSPRNG fails.
    pub fn nonce(&self) -> Result<[u8; NONCE_LEN], DevRootError> {
        let mut n = [0u8; NONCE_LEN];
        SystemRandom::new()
            .fill(&mut n)
            .map_err(|_| DevRootError::Random)?;
        // a poisoned lock still holds a whole queue: each operation is one push or remove
        let mut q = self.nonces.lock().unwrap_or_else(PoisonError::into_inner);
        if q.len() >= MAX_OUTSTANDING_NONCES {
            q.pop_front();
        }
        q.push_back(n);
        Ok(n)
    }

    /// Spends `nonce`: removes it if outstanding.
    fn spend(&self, nonce: &[u8; NONCE_LEN]) -> Result<(), DevRootError> {
        let mut q = self.nonces.lock().unwrap_or_else(PoisonError::into_inner);
        let at = q
            .iter()
            .position(|n| n == nonce)
            .ok_or(DevRootError::NonceUnknown)?;
        q.remove(at);
        Ok(())
    }

    /// Issues a development leaf for `public_key` (Q3, Q4; module doc), at the caller's trusted time `now`.
    ///
    /// Checks, in order: the role is one of [`DEV_ROOT_ROLES`]; the key is 65 bytes with a `0x04` prefix; aws-lc-rs
    /// accepts it as a P-256 point; the nonce is outstanding (it is spent here, whatever follows); `pop` is a valid
    /// ECDSA P-256 SHA-256 ASN.1 signature by that key over [`pop_message`]; `now` is before the root's `notAfter`.
    /// The leaf's identity comes only from `(node, role)` and this root's trust domain.
    ///
    /// # Errors
    /// [`DevRootError`]: `RoleNotAllowed`, `KeyFormat`, `KeyNotOnCurve`, `NonceUnknown`, `PopInvalid`, `RootExpired`,
    /// or the certificate and key-store errors.
    pub fn issue(
        &self,
        public_key: &[u8],
        pop: &[u8],
        node: &NodeId,
        role: ServiceRole,
        nonce: &[u8; NONCE_LEN],
        now: IssueTime,
    ) -> Result<DevLeaf, DevRootError> {
        let key = checked_key(public_key, role)?;
        // the nonce is spent before the signature is checked, so a failed proof cannot be retried with it
        self.spend(nonce)?;
        // SEAM-13 INV-ID-08: the leaf is issued only to the holder of the key it certifies
        key.verify_sig(&pop_message(&self.trust_domain, node, role, nonce), pop)
            .map_err(|_| DevRootError::PopInvalid)?;
        self.build_leaf(public_key, node, role, now, LEAF_LIFETIME_S)
    }

    /// Issues a development leaf for a service the development verifier admitted (WP-D3-17 slice 2, SEAM-13 §3.12):
    /// as [`DevRoot::issue`], but the proof of possession is `pop` over [`svc_pop_message`] for the device decision
    /// `device_admission` and `config_generation`, with no root nonce (the request is one round trip). The proof is
    /// checked here, by the issuer, whatever the caller checked before (INV-ID-08).
    ///
    /// # Errors
    /// As [`DevRoot::issue`], without `NonceUnknown`.
    #[allow(
        clippy::too_many_arguments,
        reason = "the issue arguments with the decision binding in place of the nonce"
    )]
    pub fn issue_admitted(
        &self,
        public_key: &[u8],
        pop: &[u8],
        node: &NodeId,
        role: ServiceRole,
        device_admission: &[u8; 16],
        config_generation: u64,
        now: IssueTime,
    ) -> Result<DevLeaf, DevRootError> {
        let key = checked_key(public_key, role)?;
        // SEAM-13 INV-ID-08: the leaf is issued only to the holder of the key it certifies
        key.verify_sig(
            &svc_pop_message(
                &self.trust_domain,
                node,
                role,
                device_admission,
                config_generation,
            ),
            pop,
        )
        .map_err(|_| DevRootError::PopInvalid)?;
        // SEAM-13 INV-ID-09: the leaf outlives the longest service decision bound to it, which never exceeds the leaf
        self.build_leaf(public_key, node, role, now, ADMITTED_LEAF_LIFETIME_S)
    }

    /// The card agent's `agent` identity at development-mode entry (WP-D3-17, XO ruling (i)): a fresh P-256 key drawn
    /// here, its proof of possession over [`pop_message`] with a root nonce, and the leaf from [`DevRoot::issue`], the
    /// one issuer. It is the identity the development verifier accepts for `RequestServiceAdmission`; the agent holds
    /// it in memory only, next to the root, and drops it with the root.
    ///
    /// # Errors
    /// As [`DevRoot::issue`]; `Random` when the key cannot be drawn.
    pub fn issue_agent_identity(
        &self,
        node: &NodeId,
        now: IssueTime,
    ) -> Result<AgentIdentity, DevRootError> {
        use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
        let rng = SystemRandom::new();
        // SEAM-13 INV-ID-14: the PKCS#8 document is held only in a zeroizing buffer and never printed
        let pkcs8 = crate::keystore::Zeroizing::new(
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
                .map_err(|_| DevRootError::Random)?
                .as_ref()
                .to_vec(),
        );
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &pkcs8)
            .map_err(|_| DevRootError::KeyFormat)?;
        let nonce = self.nonce()?;
        let pop = key
            .sign(
                &rng,
                &pop_message(&self.trust_domain, node, ServiceRole::Agent, &nonce),
            )
            .map_err(|_| DevRootError::Random)?;
        let leaf = self.issue(
            key.public_key().as_ref(),
            pop.as_ref(),
            node,
            ServiceRole::Agent,
            &nonce,
            now,
        )?;
        Ok(AgentIdentity { leaf, pkcs8 })
    }

    /// The leaf for a checked key and role (both issue paths, after their proof of possession).
    fn build_leaf(
        &self,
        public_key: &[u8],
        node: &NodeId,
        role: ServiceRole,
        now: IssueTime,
        lifetime_s: u64,
    ) -> Result<DevLeaf, DevRootError> {
        if now.0 >= self.not_after {
            return Err(DevRootError::RootExpired);
        }
        let not_before = now.0.checked_sub(SKEW_S).ok_or(CertError::TimeOutOfRange)?;
        let not_after = now.0.saturating_add(lifetime_s).min(self.not_after);
        let uri = dev_svc_uri(&self.trust_domain, node, role)?;
        // SEAM-13 INV-ID-37: the issuer writes only a URI the §3.12 grammar reads back as exactly this identity
        let parsed = parse_svc_uri(&uri).map_err(|_| DevRootError::Corrupt("leaf uri"))?;
        if parsed.trust_domain() != self.trust_domain
            || parsed.node() != *node
            || parsed.role() != role
            || parsed.qualifier().is_some()
        {
            return Err(DevRootError::Corrupt("leaf uri"));
        }
        let mut p = CertificateParams::default();
        set_validity(&mut p, not_before, not_after)?;
        let sn = serial()?;
        let serial_bytes = sn.to_bytes();
        p.serial_number = Some(sn);
        let mut dn = DistinguishedName::new();
        dn.push(
            DnType::CommonName,
            format!("{}.{}", role_token(role), node.to_text()),
        );
        p.distinguished_name = dn;
        // SEAM-13 INV-ID-37: every development leaf is an end entity, BasicConstraints CA=false
        p.is_ca = IsCa::ExplicitNoCa;
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        p.use_authority_key_identifier_extension = true;
        p.key_identifier_method = KeyIdMethod::Sha256;
        p.subject_alt_names = vec![SanType::URI(
            Ia5String::try_from(uri.clone()).map_err(|e| CertError::Encode(e.to_string()))?,
        )];
        let signer = KeyStoreSigner::new(&self.store, ROOT_KEY)?;
        let issuer_params = root_params();
        let issuer = Issuer::from_params(&issuer_params, &signer);
        let subject = P256Public {
            point: public_key.to_vec(),
        };
        let cert = p
            .signed_by(&subject, &issuer)
            .map_err(|e| CertError::Encode(e.to_string()))?;
        Ok(DevLeaf {
            cert_der: cert.into(),
            uri,
            not_after,
            serial: serial_bytes,
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn lower_hex_and_the_generated_domain_form() {
        assert_eq!(lower_hex(&[0x00, 0x9f, 0xa0, 0xff]), "009fa0ff");
        assert!(is_generated_domain("dev-0123456789abcdef"));
        // inside the §3.12 grammar but not the generated form
        assert!(is_dev_trust_domain("dev-t1") && !is_generated_domain("dev-t1"));
        assert!(!is_generated_domain("dev-0123456789abcdeg"));
        assert!(!is_generated_domain("dev-0123456789ABCDEF"));
        assert!(!is_generated_domain("dev-0123456789abcdef0"));
        assert!(!is_generated_domain("prod"));
    }

    #[test]
    fn the_pop_message_is_the_ruled_concatenation() {
        let node = NodeId::from_bytes([7; 16]).unwrap();
        let m = pop_message(
            "dev-0123456789abcdef",
            &node,
            ServiceRole::Storage,
            &[9; 32],
        );
        let mut want = b"nv-stx/dev-root-pop/v1dev-0123456789abcdef".to_vec();
        want.extend_from_slice(&[7; 16]);
        want.extend_from_slice(b"storage");
        want.extend_from_slice(&[9; 32]);
        assert_eq!(m, want);
    }
}
