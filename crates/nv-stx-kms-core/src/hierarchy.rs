//! Key hierarchy contexts and KMS-internal wrap constructions (SEAM-22 §3.5, §3.6).
//!
//! This module (WP-M0-16 tasks 2a and 2b) implements:
//!
//! * every `NXK1` context of SEAM-22 §3.6: [`EscrowContext`] (0x0101, 76 B), [`SealContext`] (0x0201, 104 B),
//!   [`KekWrapContext`] (0x0301, 104 B), [`WorkingKeyWrapContext`] (0x0302, 120 B), [`StoreValueContext`] (0x0401,
//!   60 B), [`BackupSectionContext`] (0x0501, 80 B) and [`SealedBundleContext`] (0x0601, 66 B) (sizes per SEAM-22
//!   OD-KMS-25, closed (a));
//! * `kms-kwp-ctx-v1`: `k' = HKDF-SHA-384(salt = "NVSTX-KMS-WRAP-v1", ikm = wrapping key, info = context, L = 32)`,
//!   then `AES-256-KWP(k', key)` (NIST SP 800-38F with padding), on `aws-lc-rs`;
//! * `kms-store-gcm-v1` ([`store_seal`], [`store_open`]): per value a random `salt[16]`,
//!   `k = HKDF-SHA-384(ikm = SEK of generation g, salt, info = StoreValueContext, 32)`, a random `nonce[12]`,
//!   AES-256-GCM with AAD = StoreValueContext; bytes `0x01 ‖ g u32 ‖ salt ‖ nonce ‖ ct ‖ tag[16]` (49 B overhead);
//! * commitments: `HMAC-SHA-256(secret, "nvstx-kms-commit-v1" ‖ context)`, compared in constant time.
//!
//! Contexts are typed: callers cannot wrap under an arbitrary byte string, and every field of the context is bound
//! (CT-KMS-05). All integers are big-endian and all IDs 16 bytes.

use core::fmt;

use aws_lc_rs::key_wrap::{AES_256, AesKek, KeyWrapPadded};
use aws_lc_rs::{hkdf, hmac};
use zeroize::Zeroizing;

/// `"NXK1"`: the prefix of every KMS-internal context, distinct from SEAM-02's `"NXA1"` AAD prefix.
pub const NXK1_MAGIC: [u8; 4] = *b"NXK1";
/// HKDF salt of `kms-kwp-ctx-v1`.
pub const KWP_CTX_V1_SALT: &[u8] = b"NVSTX-KMS-WRAP-v1";
/// Prefix of the commitment HMAC input.
pub const COMMIT_V1_PREFIX: &[u8] = b"nvstx-kms-commit-v1";
/// Size of every key that wraps or is wrapped by `kms-kwp-ctx-v1` in this hierarchy (32-byte AES-256 / root keys).
pub const KEY_LEN: usize = 32;

/// A 16-byte identifier (authority, tenant, namespace, hierarchy, key, domain).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Id16(pub [u8; 16]);

impl Id16 {
    /// The all-zero ID, used where SEAM-22 §3.6 says a field is zero.
    pub const ZERO: Id16 = Id16([0; 16]);
}

impl fmt::Debug for Id16 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

/// `NXK1` context kinds (SEAM-22 §3.6; append-only registry).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum NxkKind {
    /// 0x0101 EscrowContext.
    Escrow = 0x0101,
    /// 0x0102 ArrCommitContext (SEAM-22 0.9): the context of the unseal manifest's `arr_commitment`.
    ArrCommit = 0x0102,
    /// 0x0201 SealContext.
    Seal = 0x0201,
    /// 0x0301 KekWrapContext.
    KekWrap = 0x0301,
    /// 0x0302 WorkingKeyWrapContext.
    WorkingKeyWrap = 0x0302,
    /// 0x0401 StoreValueContext.
    StoreValue = 0x0401,
    /// 0x0501 BackupSectionContext.
    BackupSection = 0x0501,
    /// 0x0601 SealedBundleContext.
    SealedBundle = 0x0601,
}

/// A typed `NXK1` context: its canonical bytes are the HKDF `info` of `kms-kwp-ctx-v1`.
pub trait NxkContext {
    /// The context kind.
    const KIND: NxkKind;
    /// The fixed encoded length (SEAM-22 §3.6 Bytes column).
    const LEN: usize;
    /// The canonical big-endian encoding, `LEN` bytes long, starting with `"NXK1"` and the kind.
    fn encode(&self) -> Vec<u8>;
}

fn header(kind: NxkKind, len: usize) -> Vec<u8> {
    let mut v = Vec::with_capacity(len);
    v.extend_from_slice(&NXK1_MAGIC);
    v.extend_from_slice(&(kind as u16).to_be_bytes());
    v
}

/// The secret an escrow record protects (`secret_kind` of EscrowContext).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EscrowSecret {
    /// `secret_kind = 1`: the SEK of this `SekGeneration` (never 0). Authority-scoped.
    Sek {
        /// The `SekGeneration` (a KMS-private u32, zero-extended into the u64 field).
        generation: core::num::NonZeroU32,
    },
    /// `secret_kind = 2`: a namespace's NSK. `secret_generation` is absent (eight zero bytes).
    Nsk {
        /// The namespace's tenant.
        tenant_id: Id16,
        /// The namespace.
        namespace_id: Id16,
    },
    /// `secret_kind = 3`: the recovery-test canary. Authority-scoped; `secret_generation` absent.
    Canary,
}

impl EscrowSecret {
    const fn kind_code(self) -> u16 {
        match self {
            EscrowSecret::Sek { .. } => 1,
            EscrowSecret::Nsk { .. } => 2,
            EscrowSecret::Canary => 3,
        }
    }
}

/// 0x0101 EscrowContext (76 B): `"NXK1"` ‖ kind ‖ authority_id ‖ authority_epoch u32 ‖ secret_kind u16 ‖ tenant_id ‖
/// namespace_id ‖ recovery_generation u64 ‖ secret_generation u64.
///
/// SEK and canary escrows are authority-scoped: their tenant and namespace fields are zero (the authority has no
/// tenant; SEAM-22 §3.6 states the namespace rule, and the tenant field follows it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EscrowContext {
    /// The authority.
    pub authority_id: Id16,
    /// `AuthorityEpoch`.
    pub authority_epoch: u32,
    /// Which secret is escrowed.
    pub secret: EscrowSecret,
    /// `RecoveryGeneration` (SEAM-02 §3.8).
    pub recovery_generation: u64,
}

impl NxkContext for EscrowContext {
    const KIND: NxkKind = NxkKind::Escrow;
    const LEN: usize = 76;

    fn encode(&self) -> Vec<u8> {
        // SEAM-22 INV-KMS-41: ARR wraps only escrow material; the secret kind and scope are bound into every escrow.
        let mut v = header(Self::KIND, Self::LEN);
        v.extend_from_slice(&self.authority_id.0);
        v.extend_from_slice(&self.authority_epoch.to_be_bytes());
        v.extend_from_slice(&self.secret.kind_code().to_be_bytes());
        let (tenant, namespace, secret_generation) = match self.secret {
            EscrowSecret::Sek { generation } => {
                (Id16::ZERO, Id16::ZERO, u64::from(generation.get()))
            }
            EscrowSecret::Nsk {
                tenant_id,
                namespace_id,
            } => (tenant_id, namespace_id, 0),
            EscrowSecret::Canary => (Id16::ZERO, Id16::ZERO, 0),
        };
        v.extend_from_slice(&tenant.0);
        v.extend_from_slice(&namespace.0);
        v.extend_from_slice(&self.recovery_generation.to_be_bytes());
        v.extend_from_slice(&secret_generation.to_be_bytes());
        v
    }
}

/// 0x0102 ArrCommitContext (34 B, SEAM-22 0.9): `"NXK1"` ‖ kind ‖ authority_id ‖ authority_epoch u32 ‖
/// recovery_generation u64. The unseal manifest's `arr_commitment` is [`commitment`]`(ARR, ctx)`, i.e.
/// `HMAC-SHA-256(ARR, "nvstx-kms-commit-v1" ‖ ArrCommitContext)` (SEAM-22 §3.6, §3.14).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArrCommitContext {
    /// The authority.
    pub authority_id: Id16,
    /// `AuthorityEpoch`.
    pub authority_epoch: u32,
    /// `RecoveryGeneration` of the ARR this commitment covers.
    pub recovery_generation: u64,
}

impl NxkContext for ArrCommitContext {
    const KIND: NxkKind = NxkKind::ArrCommit;
    const LEN: usize = 34;

    fn encode(&self) -> Vec<u8> {
        // SEAM-22 INV-KMS-41: ARR's commitment is bound to its authority, epoch and recovery generation.
        let mut v = header(Self::KIND, Self::LEN);
        v.extend_from_slice(&self.authority_id.0);
        v.extend_from_slice(&self.authority_epoch.to_be_bytes());
        v.extend_from_slice(&self.recovery_generation.to_be_bytes());
        v
    }
}

/// 0x0201 SealContext (104 B): `"NXK1"` ‖ kind ‖ authority_id ‖ tenant_id ‖ namespace_id ‖ hierarchy_id ‖
/// key_class u16 ‖ key_id ‖ key_version u64 ‖ recovery_generation u64. Used for NSK→NRK/NRSK and SEK→AuSK seals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealContext {
    /// The authority.
    pub authority_id: Id16,
    /// The tenant.
    pub tenant_id: Id16,
    /// The namespace.
    pub namespace_id: Id16,
    /// The hierarchy (object, metadata, fingerprint, audit, backup; SEAM-22 §3.5).
    pub hierarchy_id: Id16,
    /// `KeyClass` code.
    pub key_class: u16,
    /// The sealed key's ID.
    pub key_id: Id16,
    /// The sealed key's version.
    pub key_version: u64,
    /// `RecoveryGeneration`.
    pub recovery_generation: u64,
}

impl NxkContext for SealContext {
    const KIND: NxkKind = NxkKind::Seal;
    const LEN: usize = 104;

    fn encode(&self) -> Vec<u8> {
        // SEAM-22 INV-KMS-04: tenant and namespace are bound, so no seal opens under another namespace's context.
        let mut v = header(Self::KIND, Self::LEN);
        v.extend_from_slice(&self.authority_id.0);
        v.extend_from_slice(&self.tenant_id.0);
        v.extend_from_slice(&self.namespace_id.0);
        v.extend_from_slice(&self.hierarchy_id.0);
        v.extend_from_slice(&self.key_class.to_be_bytes());
        v.extend_from_slice(&self.key_id.0);
        v.extend_from_slice(&self.key_version.to_be_bytes());
        v.extend_from_slice(&self.recovery_generation.to_be_bytes());
        v
    }
}

/// 0x0301 KekWrapContext (104 B): `"NXK1"` ‖ kind ‖ authority_id ‖ tenant_id ‖ namespace_id ‖ security_domain_id
/// (zero for namespace-wide purposes) ‖ purpose u16 ‖ kek_key_id ‖ kek_version u64 ‖ nrk_version u64. NRK→KEK.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KekWrapContext {
    /// The authority.
    pub authority_id: Id16,
    /// The tenant.
    pub tenant_id: Id16,
    /// The namespace.
    pub namespace_id: Id16,
    /// The security domain, or [`Id16::ZERO`] for namespace-wide purposes.
    pub security_domain_id: Id16,
    /// SEAM-15 `KeyPurpose` code.
    pub purpose: u16,
    /// The KEK's key ID.
    pub kek_key_id: Id16,
    /// The KEK version.
    pub kek_version: u64,
    /// The wrapping NRK version.
    pub nrk_version: u64,
}

impl NxkContext for KekWrapContext {
    const KIND: NxkKind = NxkKind::KekWrap;
    const LEN: usize = 104;

    fn encode(&self) -> Vec<u8> {
        // SEAM-22 INV-KMS-04: a KEK is bound to one namespace, domain and purpose.
        let mut v = header(Self::KIND, Self::LEN);
        v.extend_from_slice(&self.authority_id.0);
        v.extend_from_slice(&self.tenant_id.0);
        v.extend_from_slice(&self.namespace_id.0);
        v.extend_from_slice(&self.security_domain_id.0);
        v.extend_from_slice(&self.purpose.to_be_bytes());
        v.extend_from_slice(&self.kek_key_id.0);
        v.extend_from_slice(&self.kek_version.to_be_bytes());
        v.extend_from_slice(&self.nrk_version.to_be_bytes());
        v
    }
}

/// 0x0302 WorkingKeyWrapContext (120 B): `"NXK1"` ‖ kind ‖ authority_id ‖ tenant_id ‖ namespace_id ‖
/// security_domain_id ‖ purpose u16 ‖ working_key_id ‖ working_version u64 ‖ kek_key_id ‖ kek_version u64. KEK→working
/// key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkingKeyWrapContext {
    /// The authority.
    pub authority_id: Id16,
    /// The tenant.
    pub tenant_id: Id16,
    /// The namespace.
    pub namespace_id: Id16,
    /// The security domain.
    pub security_domain_id: Id16,
    /// SEAM-15 `KeyPurpose` code.
    pub purpose: u16,
    /// The working key's ID.
    pub working_key_id: Id16,
    /// The working key's version.
    pub working_version: u64,
    /// The wrapping KEK's ID.
    pub kek_key_id: Id16,
    /// The wrapping KEK's version.
    pub kek_version: u64,
}

impl NxkContext for WorkingKeyWrapContext {
    const KIND: NxkKind = NxkKind::WorkingKeyWrap;
    const LEN: usize = 120;

    fn encode(&self) -> Vec<u8> {
        // SEAM-22 INV-KMS-04: a working key is bound to one namespace, domain, purpose and KEK version.
        let mut v = header(Self::KIND, Self::LEN);
        v.extend_from_slice(&self.authority_id.0);
        v.extend_from_slice(&self.tenant_id.0);
        v.extend_from_slice(&self.namespace_id.0);
        v.extend_from_slice(&self.security_domain_id.0);
        v.extend_from_slice(&self.purpose.to_be_bytes());
        v.extend_from_slice(&self.working_key_id.0);
        v.extend_from_slice(&self.working_version.to_be_bytes());
        v.extend_from_slice(&self.kek_key_id.0);
        v.extend_from_slice(&self.kek_version.to_be_bytes());
        v
    }
}

/// 0x0401 StoreValueContext (60 B): `"NXK1"` ‖ kind ‖ authority_id ‖ family u8 ‖ reserved u8 (0) ‖
/// storage_key_sha256[32] ‖ record_struct_code u16 ‖ record_schema_version u16. Binds one state-store value to its
/// family, key, record type and schema version (`kms-store-gcm-v1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreValueContext {
    /// The authority.
    pub authority_id: Id16,
    /// State-store family (SEAM-22 §3.12).
    pub family: u8,
    /// SHA-256 of the value's full storage key.
    pub storage_key_sha256: [u8; 32],
    /// DM-CBE struct code of the record (`0x22xx`).
    pub record_struct_code: u16,
    /// Record schema version.
    pub record_schema_version: u16,
}

impl NxkContext for StoreValueContext {
    const KIND: NxkKind = NxkKind::StoreValue;
    const LEN: usize = 60;

    fn encode(&self) -> Vec<u8> {
        let mut v = header(Self::KIND, Self::LEN);
        v.extend_from_slice(&self.authority_id.0);
        v.push(self.family);
        // SEAM-22 OD-KMS-25: the reserved byte is always zero.
        v.push(0);
        v.extend_from_slice(&self.storage_key_sha256);
        v.extend_from_slice(&self.record_struct_code.to_be_bytes());
        v.extend_from_slice(&self.record_schema_version.to_be_bytes());
        v
    }
}

/// 0x0501 BackupSectionContext (80 B): `"NXK1"` ‖ kind ‖ authority_id ‖ backup_id ‖ section_kind u16 ‖ tenant_id ‖
/// namespace_id ‖ recovery_generation u64 (zero tenant/namespace for authority-level sections).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackupSectionContext {
    /// The authority.
    pub authority_id: Id16,
    /// The KMS backup bundle.
    pub backup_id: Id16,
    /// Section kind code (SEAM-22 §3.21).
    pub section_kind: u16,
    /// The tenant, or [`Id16::ZERO`].
    pub tenant_id: Id16,
    /// The namespace, or [`Id16::ZERO`].
    pub namespace_id: Id16,
    /// `RecoveryGeneration`.
    pub recovery_generation: u64,
}

impl NxkContext for BackupSectionContext {
    const KIND: NxkKind = NxkKind::BackupSection;
    const LEN: usize = 80;

    fn encode(&self) -> Vec<u8> {
        // SEAM-22 INV-KMS-41: ARR also wraps backup section keys; each is bound to one bundle, section and scope.
        let mut v = header(Self::KIND, Self::LEN);
        v.extend_from_slice(&self.authority_id.0);
        v.extend_from_slice(&self.backup_id.0);
        v.extend_from_slice(&self.section_kind.to_be_bytes());
        v.extend_from_slice(&self.tenant_id.0);
        v.extend_from_slice(&self.namespace_id.0);
        v.extend_from_slice(&self.recovery_generation.to_be_bytes());
        v
    }
}

/// 0x0601 SealedBundleContext (66 B): `"NXK1"` ‖ kind ‖ authority_id ‖ member_id ‖ node_id ‖ recovery_generation u64 ‖
/// sek_generation u32. The AAD of the hardware-sealed bootstrap bundle (SEAM-22 §3.6; neutral Rust name since SEAM-22
/// 0.14, kind code and bytes unchanged).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealedBundleContext {
    /// The authority.
    pub authority_id: Id16,
    /// The KMS member.
    pub member_id: Id16,
    /// The card.
    pub node_id: Id16,
    /// `RecoveryGeneration`.
    pub recovery_generation: u64,
    /// `SekGeneration`.
    pub sek_generation: u32,
}

impl NxkContext for SealedBundleContext {
    const KIND: NxkKind = NxkKind::SealedBundle;
    const LEN: usize = 66;

    fn encode(&self) -> Vec<u8> {
        let mut v = header(Self::KIND, Self::LEN);
        v.extend_from_slice(&self.authority_id.0);
        v.extend_from_slice(&self.member_id.0);
        v.extend_from_slice(&self.node_id.0);
        v.extend_from_slice(&self.recovery_generation.to_be_bytes());
        v.extend_from_slice(&self.sek_generation.to_be_bytes());
        v
    }
}

/// Version byte of `kms-store-gcm-v1` values.
pub const STORE_GCM_V1: u8 = 0x01;
/// Fixed overhead of a `kms-store-gcm-v1` value: version, generation, salt, nonce and tag.
pub const STORE_GCM_V1_OVERHEAD: usize = 1 + 4 + 16 + 12 + 16;

/// Errors of `kms-store-gcm-v1`. They carry no key material and no plaintext.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StoreGcmError {
    /// The value's version byte is not `0x01` (rejected, never guessed; SEAM-22 INV-KMS-34).
    UnknownVersion(u8),
    /// Shorter than the fixed overhead.
    Truncated,
    /// No SEK of the value's generation is available to this member.
    UnknownSekGeneration(u32),
    /// The value does not authenticate under this SEK and context.
    OpenFailed,
    /// The crypto library or random generator failed.
    Crypto,
}

impl fmt::Display for StoreGcmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreGcmError::UnknownVersion(v) => {
                write!(f, "kms-store-gcm-v1: unknown version {v:#04x}")
            }
            StoreGcmError::Truncated => f.write_str("kms-store-gcm-v1: truncated value"),
            StoreGcmError::UnknownSekGeneration(g) => {
                write!(f, "kms-store-gcm-v1: no SEK of generation {g}")
            }
            StoreGcmError::OpenFailed => f.write_str("kms-store-gcm-v1: authentication failed"),
            StoreGcmError::Crypto => f.write_str("kms-store-gcm-v1: crypto library error"),
        }
    }
}

impl std::error::Error for StoreGcmError {}

/// HKDF-Extract of RFC 5869 §2.2 computed here, `PRK = HMAC-Hash(key = salt, message = ikm)` with `alg`'s HMAC,
/// returned as the `Prk` that `alg`'s HKDF-Expand takes. Byte for byte what `hkdf::Salt::new(alg, salt)
/// .extract(ikm)` then `expand` produce (test `hand_extract_equals_salt_extract`), without its copy of `ikm`.
fn hkdf_extract(
    alg: hkdf::Algorithm,
    salt: &[u8],
    ikm: &[u8],
) -> Result<hkdf::Prk, aws_lc_rs::error::Unspecified> {
    // SEAM-22 INV-KMS-31: `Salt::extract` boxes a copy of its input keying material on the heap for the `Prk`'s
    // lifetime, so a SEK passed to it left the locked arena on every store seal/open and AuSK wrap/unwrap. Here the
    // SEK is only the HMAC message, read in place from its slot: the HMAC state that buffers it lives in this frame
    // (aws-lc `HMAC_CTX` inline in the Rust context), is overwritten by `HMAC_Final` and cleansed when it drops.
    let mut prk = Zeroizing::new([0u8; aws_lc_rs::digest::MAX_OUTPUT_LEN]);
    let tag = hmac::sign_to_buffer(
        &hmac::Key::new(alg.hmac_algorithm(), salt),
        ikm,
        prk.as_mut_slice(),
    )?;
    // SEAM-15 OD-KEY-23: residual. The `Prk` keeps the PRK (not the SEK) inline in its own value, on the caller's
    // stack, outside the locked arena, until it drops at the end of the derivation (aws-lc-rs zeroizes it then; a
    // by-value move inside aws-lc-rs may leave a stack copy until overwritten). Under the fixed kms-kwp-ctx-v1 salt
    // that PRK derives the KWP key of every context of its wrapping key while it lives. The PRK bytes of this
    // function are zeroized when `prk` drops on return.
    Ok(hkdf::Prk::new_less_safe(alg, tag))
}

/// Test-only probe fired inside each derivation after its PRK exists and before its HKDF-Expand, so a test can
/// look at this process's memory while a store or KWP operation is in flight (SEAM-22 INV-KMS-31 scan).
#[cfg(test)]
pub(crate) mod derive_probe {
    use core::cell::RefCell;

    /// The probe: called with the derivation site's name.
    pub(crate) type Probe = Box<dyn FnMut(&'static str)>;

    std::thread_local! {
        static PROBE: RefCell<Option<Probe>> = const { RefCell::new(None) };
    }

    /// Installs (or with `None` removes) this thread's probe; returns the previous one.
    pub(crate) fn set(probe: Option<Probe>) -> Option<Probe> {
        PROBE.with(|p| p.replace(probe))
    }

    pub(super) fn fire(site: &'static str) {
        PROBE.with(|p| {
            if let Some(f) = p.borrow_mut().as_mut() {
                f(site);
            }
        });
    }
}

fn store_key(
    sek: &[u8; KEY_LEN],
    salt: &[u8; 16],
    ctx: &[u8],
) -> Result<Zeroizing<[u8; KEY_LEN]>, StoreGcmError> {
    // Reading of the seam's §3.6 formula: HKDF-SHA-384(ikm = SEK of the generation, salt = per-value salt,
    // info = context, L = 32), the argument order kms-kwp-ctx-v1 names explicitly.
    // SEAM-22 INV-KMS-31: the extract step reads the SEK in place (no heap copy, `hkdf_extract`).
    let prk = hkdf_extract(hkdf::HKDF_SHA384, salt, sek).map_err(|_| StoreGcmError::Crypto)?;
    #[cfg(test)]
    derive_probe::fire("store_key");
    let info = [ctx];
    let okm = prk
        .expand(&info, Len32)
        .map_err(|_| StoreGcmError::Crypto)?;
    let mut k = Zeroizing::new([0u8; KEY_LEN]);
    okm.fill(k.as_mut_slice())
        .map_err(|_| StoreGcmError::Crypto)?;
    Ok(k)
}

fn store_seal_with(
    sek: &[u8; KEY_LEN],
    sek_generation: u32,
    ctx: &[u8],
    plaintext: &[u8],
    salt: [u8; 16],
    nonce: [u8; 12],
) -> Result<Vec<u8>, StoreGcmError> {
    use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
    let k = store_key(sek, &salt, ctx)?;
    // SEAM-15 OD-KEY-23: the AES-256-GCM key schedule lives in aws-lc's heap, outside the locked arena.
    let key = LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, k.as_slice()).map_err(|_| StoreGcmError::Crypto)?,
    );
    let mut body = plaintext.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(ctx),
        &mut body,
    )
    .map_err(|_| StoreGcmError::Crypto)?;
    let mut out = Vec::with_capacity(STORE_GCM_V1_OVERHEAD.saturating_add(plaintext.len()));
    out.push(STORE_GCM_V1);
    out.extend_from_slice(&sek_generation.to_be_bytes());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&body);
    Ok(out)
}

/// Length of the `kms-store-gcm-v1` nonce.
pub const STORE_GCM_V1_NONCE_LEN: usize = 12;
/// Offset of the nonce in a `kms-store-gcm-v1` value (`0x01 ‖ g u32 ‖ salt[16] ‖ nonce[12] ‖ ct ‖ tag[16]`).
const STORE_GCM_V1_NONCE_AT: usize = 1 + 4 + 16;

/// The nonce of a `kms-store-gcm-v1` value: the 12 bytes after version, generation and salt, stored in the clear and
/// drawn fresh from the random generator by every [`store_seal`]. `None` for anything that is not such a value.
pub fn store_value_nonce(value: &[u8]) -> Option<[u8; STORE_GCM_V1_NONCE_LEN]> {
    if value.first() != Some(&STORE_GCM_V1) || value.len() < STORE_GCM_V1_OVERHEAD {
        return None;
    }
    value
        .get(STORE_GCM_V1_NONCE_AT..STORE_GCM_V1_NONCE_AT + STORE_GCM_V1_NONCE_LEN)
        .and_then(|b| <[u8; STORE_GCM_V1_NONCE_LEN]>::try_from(b).ok())
}

/// `kms-store-gcm-v1` seal of one state-store value under the SEK of generation `sek_generation`, bound to `ctx`.
/// Salt and nonce are fresh from `rng` (the OS-backed `SystemRandom` in production).
pub fn store_seal(
    sek: &[u8; KEY_LEN],
    sek_generation: u32,
    ctx: &StoreValueContext,
    plaintext: &[u8],
    rng: &dyn aws_lc_rs::rand::SecureRandom,
) -> Result<Vec<u8>, StoreGcmError> {
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    rng.fill(&mut salt).map_err(|_| StoreGcmError::Crypto)?;
    rng.fill(&mut nonce).map_err(|_| StoreGcmError::Crypto)?;
    store_seal_with(sek, sek_generation, &ctx.encode(), plaintext, salt, nonce)
}

/// The SEK generation a `kms-store-gcm-v1` value names, after the same version and length checks [`store_open`]
/// makes first (so a caller that looks the SEK up by closure refuses exactly as [`store_open`] does).
///
/// # Errors
/// [`StoreGcmError::UnknownVersion`] or [`StoreGcmError::Truncated`].
pub fn store_value_generation(value: &[u8]) -> Result<u32, StoreGcmError> {
    let (&version, rest) = value.split_first().ok_or(StoreGcmError::Truncated)?;
    // SEAM-22 INV-KMS-34: an unknown value version is rejected, never reinterpreted.
    if version != STORE_GCM_V1 {
        return Err(StoreGcmError::UnknownVersion(version));
    }
    if value.len() < STORE_GCM_V1_OVERHEAD {
        return Err(StoreGcmError::Truncated);
    }
    let mut g = [0u8; 4];
    g.copy_from_slice(rest.get(..4).ok_or(StoreGcmError::Truncated)?);
    Ok(u32::from_be_bytes(g))
}

fn store_open_raw<'a>(
    sek_for: impl Fn(u32) -> Option<&'a [u8; KEY_LEN]>,
    ctx: &[u8],
    value: &[u8],
) -> Result<Zeroizing<Vec<u8>>, StoreGcmError> {
    use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
    let generation = store_value_generation(value)?;
    // version byte and generation, both checked above
    let rest = value.get(5..).ok_or(StoreGcmError::Truncated)?;
    let (salt, rest) = rest.split_at(16);
    let (nonce, sealed) = rest.split_at(12);
    let sek = sek_for(generation).ok_or(StoreGcmError::UnknownSekGeneration(generation))?;
    let mut s = [0u8; 16];
    s.copy_from_slice(salt);
    let mut n = [0u8; 12];
    n.copy_from_slice(nonce);
    let k = store_key(sek, &s, ctx)?;
    // SEAM-15 OD-KEY-23: the AES-256-GCM key schedule lives in aws-lc's heap, outside the locked arena.
    let key = LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, k.as_slice()).map_err(|_| StoreGcmError::Crypto)?,
    );
    let mut buf = Zeroizing::new(sealed.to_vec());
    let len = key
        .open_in_place(
            Nonce::assume_unique_for_key(n),
            Aad::from(ctx),
            buf.as_mut_slice(),
        )
        .map_err(|_| StoreGcmError::OpenFailed)?
        .len();
    buf.truncate(len);
    Ok(buf)
}

/// `kms-store-gcm-v1` open. `sek_for` returns the SEK of a generation this member holds. Fails unless the version,
/// generation, SEK, context and every byte of salt, nonce, ciphertext and tag are exactly those sealed.
pub fn store_open<'a>(
    sek_for: impl Fn(u32) -> Option<&'a [u8; KEY_LEN]>,
    ctx: &StoreValueContext,
    value: &[u8],
) -> Result<Zeroizing<Vec<u8>>, StoreGcmError> {
    store_open_raw(sek_for, &ctx.encode(), value)
}

/// Errors of the hierarchy constructions. They carry no key material and no context bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HierarchyError {
    /// The wrapped bytes did not authenticate under this wrapping key and context (wrong key, wrong context,
    /// tampered ciphertext).
    UnwrapFailed,
    /// The key to wrap has an unsupported length (must be 1..=4096 bytes for KWP; the hierarchy uses 32).
    BadKeyLength,
    /// The crypto library refused an operation that should not fail on valid input.
    Crypto,
}

impl fmt::Display for HierarchyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            HierarchyError::UnwrapFailed => {
                "kms-kwp-ctx-v1: unwrap failed (wrong key, context or ciphertext)"
            }
            HierarchyError::BadKeyLength => "kms-kwp-ctx-v1: unsupported key length",
            HierarchyError::Crypto => "kms-kwp-ctx-v1: crypto library error",
        })
    }
}

impl std::error::Error for HierarchyError {}

struct Len32;

impl hkdf::KeyType for Len32 {
    fn len(&self) -> usize {
        KEY_LEN
    }
}

/// `k' = HKDF-SHA-384(salt, ikm = wrapping_key, info = context, L = 32)`, under `kms-kwp-ctx-v1`'s salt.
fn derive_kwp_key(
    wrapping_key: &[u8; KEY_LEN],
    context: &[u8],
) -> Result<Zeroizing<[u8; KEY_LEN]>, HierarchyError> {
    derive_kwp_key_salted(KWP_CTX_V1_SALT, wrapping_key, context)
}

/// `k' = HKDF-SHA-384(salt, ikm = wrapping_key, info = context, L = 32)`: the one derivation of both seams' KWP
/// constructions, which differ only in their salt (SEAM-15 OD-KEY-02 C5).
fn derive_kwp_key_salted(
    salt: &[u8],
    wrapping_key: &[u8; KEY_LEN],
    context: &[u8],
) -> Result<Zeroizing<[u8; KEY_LEN]>, HierarchyError> {
    // SEAM-22 INV-KMS-31: the extract step reads the wrapping key (the SEK for the AuSK) in place, no heap copy.
    let prk =
        hkdf_extract(hkdf::HKDF_SHA384, salt, wrapping_key).map_err(|_| HierarchyError::Crypto)?;
    #[cfg(test)]
    derive_probe::fire("derive_kwp_key");
    let info = [context];
    let okm = prk
        .expand(&info, Len32)
        .map_err(|_| HierarchyError::Crypto)?;
    let mut k = Zeroizing::new([0u8; KEY_LEN]);
    okm.fill(k.as_mut_slice())
        .map_err(|_| HierarchyError::Crypto)?;
    Ok(k)
}

fn wrap_raw(
    wrapping_key: &[u8; KEY_LEN],
    context: &[u8],
    key: &[u8],
) -> Result<Vec<u8>, HierarchyError> {
    if key.is_empty() || key.len() > 4096 {
        return Err(HierarchyError::BadKeyLength);
    }
    let k = derive_kwp_key(wrapping_key, context)?;
    let kek = AesKek::new(&AES_256, k.as_slice()).map_err(|_| HierarchyError::Crypto)?;
    // KWP output: 8-byte header plus the plaintext padded to a multiple of 8.
    let mut out = vec![0u8; key.len().saturating_add(16)];
    let n = kek
        .wrap_with_padding(key, &mut out)
        .map_err(|_| HierarchyError::Crypto)?
        .len();
    out.truncate(n);
    Ok(out)
}

fn unwrap_raw(
    wrapping_key: &[u8; KEY_LEN],
    context: &[u8],
    wrapped: &[u8],
) -> Result<Zeroizing<Vec<u8>>, HierarchyError> {
    let k = derive_kwp_key(wrapping_key, context)?;
    let kek = AesKek::new(&AES_256, k.as_slice()).map_err(|_| HierarchyError::Crypto)?;
    let mut out = Zeroizing::new(vec![0u8; wrapped.len()]);
    let n = kek
        .unwrap_with_padding(wrapped, out.as_mut_slice())
        .map_err(|_| HierarchyError::UnwrapFailed)?
        .len();
    out.truncate(n);
    Ok(out)
}

/// `kms-kwp-ctx-v1` wrap of `key` under `wrapping_key`, bound to the typed context `ctx`.
pub fn kwp_ctx_v1_wrap<C: NxkContext>(
    wrapping_key: &[u8; KEY_LEN],
    ctx: &C,
    key: &[u8],
) -> Result<Vec<u8>, HierarchyError> {
    wrap_raw(wrapping_key, &ctx.encode(), key)
}

/// `kms-kwp-ctx-v1` unwrap. Fails with [`HierarchyError::UnwrapFailed`] unless the wrapping key, every context field
/// and the ciphertext are exactly those used to wrap (CT-KMS-05). The result is zeroized on drop.
pub fn kwp_ctx_v1_unwrap<C: NxkContext>(
    wrapping_key: &[u8; KEY_LEN],
    ctx: &C,
    wrapped: &[u8],
) -> Result<Zeroizing<Vec<u8>>, HierarchyError> {
    unwrap_raw(wrapping_key, &ctx.encode(), wrapped)
}

/// `kms-kwp-ctx-v1` unwrap straight into `out` (a locked arena slot), with no intermediate buffer of this crate's;
/// returns the unwrapped length. `out` must hold at least `wrapped.len() - 8` bytes. On an error `out` may hold
/// partial bytes: the caller wipes it (a slot zeroizes on drop).
///
/// # Errors
/// [`HierarchyError::UnwrapFailed`] as [`kwp_ctx_v1_unwrap`], also when `out` is too short.
pub fn kwp_ctx_v1_unwrap_into<C: NxkContext>(
    wrapping_key: &[u8; KEY_LEN],
    ctx: &C,
    wrapped: &[u8],
    out: &mut [u8],
) -> Result<usize, HierarchyError> {
    let k = derive_kwp_key(wrapping_key, &ctx.encode())?;
    let kek = AesKek::new(&AES_256, k.as_slice()).map_err(|_| HierarchyError::Crypto)?;
    kek.unwrap_with_padding(wrapped, out)
        .map(|plain| plain.len())
        .map_err(|_| HierarchyError::UnwrapFailed)
}

/// HKDF salt of SEAM-15 `aes256-kwp-ctx-v1` (§3.7.3), distinct from `kms-kwp-ctx-v1`'s (OD-KEY-02 C5).
pub const KEY_WRAP_V1_SALT: &[u8] = b"NVSTX-KEY-WRAP-v1";
/// Length of an `aes256-kwp-ctx-v1` wrap of a 32-byte DEK (SEAM-15 §3.7.3 Output column).
pub const KEY_WRAP_V1_WRAPPED_LEN: usize = 40;

/// The `aes256-kwp-ctx-v1` key `k' = HKDF-SHA-384("NVSTX-KEY-WRAP-v1", kek, WrapContext v1, 32)`, refusing a context
/// whose `wrap_alg` is not `aes256-kwp-ctx-v1` (SEAM-15 INV-KEY-14: the context binds the construction).
fn key_wrap_v1_key(
    kek: &[u8; KEY_LEN],
    ctx: &nv_stx_kms_proto::wrap_context::WrapContext,
) -> Result<Zeroizing<[u8; KEY_LEN]>, HierarchyError> {
    if ctx.wrap_alg() != nv_stx_kms_proto::wrap_context::WrapAlg::Aes256KwpCtxV1 {
        return Err(HierarchyError::UnwrapFailed);
    }
    // SEAM-15 OD-KEY-23: the HMAC/HKDF state built from the KEK lives in aws-lc's memory for this call
    derive_kwp_key_salted(KEY_WRAP_V1_SALT, kek, &ctx.to_bytes())
}

/// SEAM-15 `aes256-kwp-ctx-v1` (§3.7.3, OD-KEY-02 (a)): `AES-256-KWP(k', dek)` with
/// `k' = HKDF-SHA-384(salt = "NVSTX-KEY-WRAP-v1", ikm = kek, info = WrapContext v1, L = 32)`; 40 bytes for a 32-byte
/// DEK. The KMS wraps pool DEKs under a namespace KEK with it (SEAM-22 §3.6 second row), so clients persist a standard
/// WRAPPED_DEK.
///
/// # Errors
/// [`HierarchyError::UnwrapFailed`] for a context of another wrap algorithm; [`HierarchyError::Crypto`].
pub fn key_wrap_v1_wrap(
    kek: &[u8; KEY_LEN],
    ctx: &nv_stx_kms_proto::wrap_context::WrapContext,
    dek: &[u8; KEY_LEN],
) -> Result<[u8; KEY_WRAP_V1_WRAPPED_LEN], HierarchyError> {
    let k = key_wrap_v1_key(kek, ctx)?;
    let aes = AesKek::new(&AES_256, k.as_slice()).map_err(|_| HierarchyError::Crypto)?;
    let mut out = [0u8; KEY_WRAP_V1_WRAPPED_LEN];
    let n = aes
        .wrap_with_padding(dek, &mut out)
        .map_err(|_| HierarchyError::Crypto)?
        .len();
    if n != KEY_WRAP_V1_WRAPPED_LEN {
        return Err(HierarchyError::Crypto);
    }
    Ok(out)
}

/// The `aes256-kwp-ctx-v1` unwrap of `wrapped` straight into `out` (a locked 32-byte slot). Every failure (wrong KEK,
/// any context field changed, a tampered or mis-sized wrap, a context of another wrap algorithm) is the one class
/// [`HierarchyError::UnwrapFailed`] (SEAM-15 OD-KEY-02 C4), and `out` is wiped on it, so no partial key byte is
/// released.
///
/// # Errors
/// [`HierarchyError::UnwrapFailed`]; [`HierarchyError::BadKeyLength`] when `out` is not 32 bytes.
pub fn key_wrap_v1_unwrap_into(
    kek: &[u8; KEY_LEN],
    ctx: &nv_stx_kms_proto::wrap_context::WrapContext,
    wrapped: &[u8],
    out: &mut [u8],
) -> Result<(), HierarchyError> {
    if out.len() != KEY_LEN {
        return Err(HierarchyError::BadKeyLength);
    }
    let r = (|| {
        if wrapped.len() != KEY_WRAP_V1_WRAPPED_LEN {
            return Err(HierarchyError::UnwrapFailed);
        }
        let k = key_wrap_v1_key(kek, ctx)?;
        let aes = AesKek::new(&AES_256, k.as_slice()).map_err(|_| HierarchyError::Crypto)?;
        // KWP's in-place output needs the padded length (40 - 8 = 32 for a DEK); a shorter plaintext is refused
        match aes.unwrap_with_padding(wrapped, out) {
            Ok(plain) if plain.len() == KEY_LEN => Ok(()),
            _ => Err(HierarchyError::UnwrapFailed),
        }
    })();
    if r.is_err() {
        // SEAM-15 OD-KEY-02: (C4) no partial key bytes are released
        zeroize::Zeroize::zeroize(out);
        return Err(HierarchyError::UnwrapFailed);
    }
    Ok(())
}

/// Test-only probe fired in [`commitment`] and [`verify_commitment`], whose HMAC key is the secret itself (SEK,
/// canary or ARR): `enter` before the `hmac::Key` exists, `keyed` while it lives (in [`commitment`] beside its
/// `hmac::Context`), `dropped` after both are dropped; with the secret's address, so a test can look at this process's
/// memory while the secret keys an HMAC (SEAM-22 INV-KMS-31 scan).
#[cfg(test)]
pub(crate) mod commit_probe {
    use core::cell::RefCell;

    /// The probe: called with the function's name, the phase and the secret's address.
    pub(crate) type Probe = Box<dyn FnMut(&'static str, &'static str, usize)>;

    std::thread_local! {
        static PROBE: RefCell<Option<Probe>> = const { RefCell::new(None) };
    }

    /// Installs (or with `None` removes) this thread's probe; returns the previous one.
    pub(crate) fn set(probe: Option<Probe>) -> Option<Probe> {
        PROBE.with(|p| p.replace(probe))
    }

    pub(super) fn fire(site: &'static str, phase: &'static str, secret: &[u8]) {
        PROBE.with(|p| {
            if let Some(f) = p.borrow_mut().as_mut() {
                f(site, phase, secret.as_ptr() as usize);
            }
        });
    }
}

fn commitment_raw(secret: &[u8], context: &[u8]) -> [u8; 32] {
    #[cfg(test)]
    commit_probe::fire("commitment", "enter", secret);
    let mut out = [0u8; 32];
    {
        // SEAM-22 INV-KMS-31: the HMAC key (the secret itself) is read in place and not copied: aws-lc-rs holds the
        // `HMAC_CTX` inline in the `hmac::Key` and `HMAC_Init_ex` cleanses its stack key block before returning
        // (scan: `commitment_hmac_keys_are_not_copied`).
        // SEAM-15 OD-KEY-23: residual. The `HMAC_CTX` in the `Key` and its clone in the `Context` (the SHA-256 states
        // after `K ^ ipad` and `K ^ opad`, key-equivalent for this HMAC) sit on this stack outside the locked arena
        // until they drop (cleansed by `HMAC_CTX_cleanup`; a by-value move inside aws-lc-rs may leave a stack copy).
        let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
        let mut c = hmac::Context::with_key(&key);
        c.update(COMMIT_V1_PREFIX);
        c.update(context);
        #[cfg(test)]
        commit_probe::fire("commitment", "keyed", secret);
        let tag = c.sign();
        out.copy_from_slice(tag.as_ref());
    }
    #[cfg(test)]
    commit_probe::fire("commitment", "dropped", secret);
    out
}

/// Commitment `HMAC-SHA-256(secret, "nvstx-kms-commit-v1" ‖ context)`: detects a wrong reconstruction without
/// revealing the secret (SEAM-22 §3.6).
pub fn commitment<C: NxkContext>(secret: &[u8], ctx: &C) -> [u8; 32] {
    commitment_raw(secret, &ctx.encode())
}

/// Constant-time check of a commitment.
pub fn verify_commitment<C: NxkContext>(secret: &[u8], ctx: &C, expected: &[u8; 32]) -> bool {
    #[cfg(test)]
    commit_probe::fire("verify_commitment", "enter", secret);
    let mut msg = Vec::with_capacity(COMMIT_V1_PREFIX.len().saturating_add(C::LEN));
    msg.extend_from_slice(COMMIT_V1_PREFIX);
    msg.extend_from_slice(&ctx.encode());
    let ok = {
        // SEAM-22 INV-KMS-31: the HMAC key is read in place and not copied, as in `commitment_raw`.
        // SEAM-15 OD-KEY-23: residual, the key-equivalent `HMAC_CTX` states on this stack, as in `commitment_raw`.
        let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
        #[cfg(test)]
        commit_probe::fire("verify_commitment", "keyed", secret);
        hmac::verify(&key, &msg, expected).is_ok()
    };
    #[cfg(test)]
    commit_probe::fire("verify_commitment", "dropped", secret);
    ok
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Parses `tests/vectors/kms-kwp-ctx-v1.txt` (written by `tools/fixture-ref/kms_ref.py`).
    fn vectors() -> Vec<std::collections::BTreeMap<String, Vec<u8>>> {
        parse_vectors(include_str!("../tests/vectors/kms-kwp-ctx-v1.txt"))
    }

    /// Line-format parser: `[name]` sections of `key=hex` lines; a `generation` value is decimal, stored as u32 BE.
    fn parse_vectors(text: &str) -> Vec<std::collections::BTreeMap<String, Vec<u8>>> {
        let mut cases = Vec::new();
        let mut cur: Option<std::collections::BTreeMap<String, Vec<u8>>> = None;
        for line in text.lines().map(str::trim) {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
                if let Some(c) = cur.take() {
                    cases.push(c);
                }
                let mut m = std::collections::BTreeMap::new();
                m.insert("name".to_string(), name.as_bytes().to_vec());
                cur = Some(m);
                continue;
            }
            let (k, v) = line.split_once('=').expect("key=value");
            if k == "generation" {
                let g: u32 = v.parse().expect("decimal generation");
                cur.as_mut()
                    .expect("section")
                    .insert(k.to_string(), g.to_be_bytes().to_vec());
                continue;
            }
            let bytes = (0..v.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&v[i..i + 2], 16).expect("hex"))
                .collect();
            cur.as_mut().expect("section").insert(k.to_string(), bytes);
        }
        cases.extend(cur);
        cases
    }

    fn key32(v: &[u8]) -> [u8; 32] {
        v.try_into().expect("32-byte key")
    }

    /// The field values `kms_ref.py` uses (documented there).
    fn reference_contexts() -> Vec<(&'static str, Vec<u8>)> {
        let a = Id16([0xA1; 16]);
        let t = Id16([0xB2; 16]);
        let n = Id16([0xC3; 16]);
        let sek = EscrowContext {
            authority_id: a,
            authority_epoch: 7,
            secret: EscrowSecret::Sek {
                generation: core::num::NonZeroU32::new(5).expect("non-zero"),
            },
            recovery_generation: 3,
        };
        let nsk = EscrowContext {
            secret: EscrowSecret::Nsk {
                tenant_id: t,
                namespace_id: n,
            },
            ..sek
        };
        let canary = EscrowContext {
            secret: EscrowSecret::Canary,
            ..sek
        };
        let seal = SealContext {
            authority_id: a,
            tenant_id: t,
            namespace_id: n,
            hierarchy_id: Id16([0xD4; 16]),
            key_class: 4,
            key_id: Id16([0xE5; 16]),
            key_version: 9,
            recovery_generation: 3,
        };
        let kek = KekWrapContext {
            authority_id: a,
            tenant_id: t,
            namespace_id: n,
            security_domain_id: Id16([0xF6; 16]),
            purpose: 0x0102,
            kek_key_id: Id16([0x17; 16]),
            kek_version: 11,
            nrk_version: 2,
        };
        let wk = WorkingKeyWrapContext {
            authority_id: a,
            tenant_id: t,
            namespace_id: n,
            security_domain_id: Id16([0xF6; 16]),
            purpose: 0x0102,
            working_key_id: Id16([0x28; 16]),
            working_version: 13,
            kek_key_id: Id16([0x17; 16]),
            kek_version: 11,
        };
        vec![
            ("escrow-sek", sek.encode()),
            ("escrow-nsk", nsk.encode()),
            ("escrow-canary", canary.encode()),
            ("seal", seal.encode()),
            ("kek-wrap", kek.encode()),
            ("working-key-wrap", wk.encode()),
            ("store-value", reference_store_value().encode()),
            (
                "backup-section",
                BackupSectionContext {
                    authority_id: a,
                    backup_id: Id16([0x39; 16]),
                    section_kind: 2,
                    tenant_id: t,
                    namespace_id: n,
                    recovery_generation: 3,
                }
                .encode(),
            ),
            (
                "tpm-bundle",
                SealedBundleContext {
                    authority_id: a,
                    member_id: Id16([0x4A; 16]),
                    node_id: Id16([0x5B; 16]),
                    recovery_generation: 3,
                    sek_generation: 5,
                }
                .encode(),
            ),
        ]
    }

    /// The StoreValueContext `kms_ref.py` uses: family 0x15, struct 0x2205, schema 1,
    /// storage key hash SHA-256("kms_ref storage key").
    fn reference_store_value() -> StoreValueContext {
        let mut skh = [0u8; 32];
        skh.copy_from_slice(
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b"kms_ref storage key").as_ref(),
        );
        StoreValueContext {
            authority_id: Id16([0xA1; 16]),
            family: 0x15,
            storage_key_sha256: skh,
            record_struct_code: 0x2205,
            record_schema_version: 1,
        }
    }

    #[test]
    fn kms_store_gcm_v1_matches_reference() {
        let cases = parse_vectors(include_str!("../tests/vectors/kms-store-gcm-v1.txt"));
        assert_eq!(cases.len(), 3);
        let ctx = reference_store_value();
        let salt: [u8; 16] = core::array::from_fn(|i| i as u8);
        let nonce: [u8; 12] = core::array::from_fn(|i| 0xA0 + i as u8);
        for c in &cases {
            assert_eq!(c["context"], ctx.encode(), "context bytes agree");
            let sek = key32(&c["sek"]);
            let generation =
                u32::from_be_bytes(c["generation"].as_slice().try_into().expect("u32"));
            // The Rust seal with the reference's fixed salt/nonce equals the reference value byte for byte.
            let ours = store_seal_with(
                &sek,
                generation,
                &ctx.encode(),
                &c["plaintext"],
                salt,
                nonce,
            )
            .expect("seal");
            assert_eq!(ours, c["sealed"]);
            // The nonce of the reference value is read back in the clear (the destruction scan's needle).
            assert_eq!(store_value_nonce(&c["sealed"]), Some(nonce));
            let mut other = c["sealed"].clone();
            other[0] = 0x02;
            assert_eq!(
                store_value_nonce(&other),
                None,
                "not a kms-store-gcm-v1 value"
            );
            assert_eq!(
                store_value_nonce(&c["sealed"][..STORE_GCM_V1_OVERHEAD - 1]),
                None
            );
            // The Rust open recovers the reference plaintext.
            let opened = store_open(|g| (g == generation).then_some(&sek), &ctx, &c["sealed"])
                .expect("open");
            assert_eq!(opened.as_slice(), c["plaintext"].as_slice());
            // DENY twin: a tampered tag fails.
            let mut bad = c["sealed"].clone();
            if let Some(b) = bad.last_mut() {
                *b ^= 1;
            }
            assert_eq!(
                store_open(|g| (g == generation).then_some(&sek), &ctx, &bad).map(|_| ()),
                Err(StoreGcmError::OpenFailed)
            );
        }
    }

    #[test]
    fn aad_ignoring_store_seal_would_be_caught() {
        // Falsification of the CT-KMS-05 store-gcm flips: with an empty AAD/info the value opens under any context;
        // bound to the context it does not.
        let sek = [3u8; 32];
        let a = reference_store_value().encode();
        let mut b = a.clone();
        if let Some(x) = b.last_mut() {
            *x ^= 1;
        }
        let loose = store_seal_with(&sek, 1, &[], b"v", [0; 16], [0; 12]).expect("seal");
        assert!(store_open_raw(|_| Some(&sek), &[], &loose).is_ok());
        let bound = store_seal_with(&sek, 1, &a, b"v", [0; 16], [0; 12]).expect("seal");
        assert!(store_open_raw(|_| Some(&sek), &a, &bound).is_ok());
        assert_eq!(
            store_open_raw(|_| Some(&sek), &b, &bound).map(|_| ()),
            Err(StoreGcmError::OpenFailed)
        );
    }

    #[test]
    fn kms_kwp_ctx_v1_matches_reference() {
        let cases = vectors();
        let ours = reference_contexts();
        assert_eq!(cases.len(), ours.len(), "one vector per reference context");
        for (case, (name, ctx)) in cases.iter().zip(ours) {
            assert_eq!(case["name"], name.as_bytes());
            // Independent encodings of the same field values agree byte for byte.
            assert_eq!(case["context"], ctx, "{name}: context bytes");
            let wk = key32(&case["wrapping_key"]);
            let key = &case["key"];
            // KWP is deterministic: the Rust wrap equals the reference wrap.
            assert_eq!(
                wrap_raw(&wk, &ctx, key).expect("wrap"),
                case["wrapped"],
                "{name}: wrapped"
            );
            assert_eq!(
                unwrap_raw(&wk, &ctx, &case["wrapped"])
                    .expect("unwrap")
                    .as_slice(),
                key.as_slice()
            );
            assert_eq!(
                commitment_raw(key, &ctx).as_slice(),
                case["commitment"].as_slice(),
                "{name}: commitment"
            );
            // DENY twin: a tampered reference ciphertext fails.
            let mut bad = case["wrapped"].clone();
            if let Some(b) = bad.last_mut() {
                *b ^= 1;
            }
            assert_eq!(
                unwrap_raw(&wk, &ctx, &bad).map(|_| ()),
                Err(HierarchyError::UnwrapFailed)
            );
        }
    }

    struct OkmLen(usize);

    impl hkdf::KeyType for OkmLen {
        fn len(&self) -> usize {
            self.0
        }
    }

    fn expand_to(prk: &hkdf::Prk, info: &[u8], len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        prk.expand(&[info], OkmLen(len))
            .expect("expand")
            .fill(&mut out)
            .expect("fill");
        out
    }

    /// The extract path the two derivation sites used before (#1479 review M1), kept only as this test's oracle:
    /// `Salt::extract` then HKDF-Expand to `len` bytes.
    fn salt_extract_expand(salt: &[u8], ikm: &[u8], info: &[u8], len: usize) -> Vec<u8> {
        expand_to(
            &hkdf::Salt::new(hkdf::HKDF_SHA384, salt).extract(ikm),
            info,
            len,
        )
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    }

    /// KAT for the hand HKDF-Extract (SEAM-22 INV-KMS-31): the construction is RFC 5869's (A.1, an independent
    /// vector), and for the reference SEK and wrapping keys every key the two sites derive (the kms-store-gcm-v1
    /// value key, the kms-kwp-ctx-v1 key of every reference context) equals the old `Salt::extract` path's, as do
    /// longer expansions of the same PRK, so no stored byte changes (the golden tests above check the stored bytes).
    #[test]
    fn hand_extract_equals_salt_extract() {
        // RFC 5869 A.1 (HKDF-SHA-256): PRK = HMAC(salt, IKM), then the RFC's OKM from the hand-built Prk.
        let ikm = [0x0b; 22];
        let salt: Vec<u8> = (0x00..=0x0c).collect();
        let info: Vec<u8> = (0xf0..=0xf9).collect();
        assert_eq!(
            hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &salt), &ikm).as_ref(),
            hex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5").as_slice()
        );
        let prk = hkdf_extract(hkdf::HKDF_SHA256, &salt, &ikm).expect("extract");
        assert_eq!(
            expand_to(&prk, &info, 42),
            hex(
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
            )
        );

        // store_key: SEK of the reference vector, a per-value salt, info = the reference StoreValueContext.
        let store = parse_vectors(include_str!("../tests/vectors/kms-store-gcm-v1.txt"));
        let ctx = reference_store_value().encode();
        let salt: [u8; 16] = core::array::from_fn(|i| i as u8);
        for c in &store {
            let sek = key32(&c["sek"]);
            assert_eq!(
                store_key(&sek, &salt, &ctx).expect("store key").to_vec(),
                salt_extract_expand(&salt, &sek, &ctx, KEY_LEN),
                "store value key"
            );
            let prk = hkdf_extract(hkdf::HKDF_SHA384, &salt, &sek).expect("extract");
            for len in [48, 96, 255 * 48] {
                assert_eq!(
                    expand_to(&prk, &ctx, len),
                    salt_extract_expand(&salt, &sek, &ctx, len),
                    "store PRK, {len}-byte expansion"
                );
            }
        }

        // derive_kwp_key: fixed salt, each reference wrapping key and context.
        for (case, (name, ctx)) in vectors().iter().zip(reference_contexts()) {
            let wk = key32(&case["wrapping_key"]);
            assert_eq!(
                derive_kwp_key(&wk, &ctx).expect("kwp key").to_vec(),
                salt_extract_expand(KWP_CTX_V1_SALT, &wk, &ctx, KEY_LEN),
                "{name}: kwp key"
            );
            let prk = hkdf_extract(hkdf::HKDF_SHA384, KWP_CTX_V1_SALT, &wk).expect("extract");
            assert_eq!(
                expand_to(&prk, &ctx, 96),
                salt_extract_expand(KWP_CTX_V1_SALT, &wk, &ctx, 96),
                "{name}: kwp PRK"
            );
        }
    }

    #[test]
    fn context_ignoring_construction_would_be_caught() {
        // Falsification of CT-KMS-05: a construction that ignores the context (empty info) unwraps under any
        // context, which the field-flip tests would then report. Shown here on the raw path.
        let wk = [7u8; 32];
        let ctx_a = reference_contexts().remove(0).1;
        let mut ctx_b = ctx_a.clone();
        if let Some(b) = ctx_b.last_mut() {
            *b ^= 1;
        }
        let ignoring = wrap_raw(&wk, &[], &[9u8; 32]).expect("wrap");
        assert!(unwrap_raw(&wk, &[], &ignoring).is_ok());
        let bound = wrap_raw(&wk, &ctx_a, &[9u8; 32]).expect("wrap");
        assert!(unwrap_raw(&wk, &ctx_a, &bound).is_ok());
        assert_eq!(
            unwrap_raw(&wk, &ctx_b, &bound).map(|_| ()),
            Err(HierarchyError::UnwrapFailed)
        );
    }
}
