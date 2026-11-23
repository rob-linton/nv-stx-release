//! Scoped capabilities, token form (SEAM-14 §3.15, 0.12; D36 D4b): the MACed token one admitted kernel hands another
//! across a process boundary. `mint` builds it; `verify` runs the holder's checks 1-7 in the fixed §3.15 order and
//! stops at the first failure with no partial result. `reverify_publish` is the 0.25 `PUBLISH` re-run in the same
//! execution (steps 1, 2, 3a, 3b, 5, 6 and 7, never step 4), proven by the head's opaque `StagePass` (D36 D9-3b;
//! names in SEAM-14 0.29, nv-stx7, pending). Both run one private core.
//!
//! - **Token.** DM-CBE(`CapHeader`, struct code `0x1401`) ‖ DM-CBE(`CapBody`, `0x1402`) ‖ tag, where
//!   `tag = HMAC-SHA256(session_cap_key, "NXCAP1" ‖ header ‖ body)`; at most [`MAX_TOKEN_LEN`] (4,096) bytes at both
//!   ends.
//! - **Binding.** The body carries the SEAM-02 `CapabilityBinding` the issuing kernel built; the holder decodes a
//!   `CapabilityBindingClaim` and compares it, never converting it (SEAM-02 INV-DM-32).
//! - **Holder.** `InstanceRef` plus the [`device_context_digest`] over the holder's SEAM-13 service admission decision.
//! - **Not here.** The session key's derivation (§3.15.1) is the SEAM-08 session code's: this module takes the 32 bytes
//!   and the `cap_key_id`. Attenuation is not in this version (no S2b-2 use); a token with `parent` or the
//!   `attenuated` flag is refused. The step 3a audit event is the caller's ([`Refusal::security_event`]).

use std::collections::HashMap;

use aws_lc_rs::{digest, hmac};
use nv_stx_types::Cbe;
#[cfg(any(
    feature = "mint",
    feature = "mint-replica-write",
    feature = "mint-peer-fetch"
))]
use nv_stx_types::canon::Writer;
use nv_stx_types::canon::{Reader, StructCode};
#[cfg(feature = "mint")]
use nv_stx_types::context::CapabilityBinding;
use nv_stx_types::context::{
    AdmissionRef, BoundGeneration, CapabilityBindingClaim, ExtensionContext, OperationCode,
};
use nv_stx_types::error::DomainError;
use nv_stx_types::generation::{ExecutionGeneration, PolicyGeneration};
use nv_stx_types::handle::ByteRange;
use nv_stx_types::id::{AdmissionId, BucketId, NodeId, PrincipalId, ScopedCapabilityId};
use nv_stx_types::scope::NamespaceScope;
use nv_stx_types::topology::{InstanceRef, ServiceInstanceRef};
use nv_stx_types::version::ObjectIdentity;
use zeroize::Zeroizing;

use crate::error::AuthError;

/// `CapHeader.version` of this format.
pub const CAPABILITY_VERSION: u8 = 1;
/// SEAM-14 §3.15: the encoded token's bound (SEAM-08 `Dispatch.capability`).
pub const MAX_TOKEN_LEN: usize = 4_096;
/// SEAM-14 §3.15: default lifetime.
pub const DEFAULT_TTL_MS: u32 = 30_000;
/// SEAM-14 §3.15: longest lifetime.
pub const MAX_TTL_MS: u32 = 300_000;
/// SEAM-14 §3.15 `io`: at most 1,024 bytes.
pub const MAX_IO_LEN: usize = 1_024;
/// DM-CBE struct codes (SEAM-02 §3.16a, SEAM-14 block).
pub const CAP_HEADER_CODE: u16 = 0x1401;
/// See [`CAP_HEADER_CODE`].
pub const CAP_BODY_CODE: u16 = 0x1402;

const MAC_DOMAIN: &[u8] = b"NXCAP1";
const DEVICE_LABEL: &[u8] = b"nvstx-cap-device-v1";
const TAG_LEN: usize = 32;

/// `CapKind` (SEAM-14 §3.15). The token form of this version carries kinds 1-7 and 13-15; the others are value forms
/// or arrive with their ops mapping, and are refused as tokens.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CapKind {
    /// 1, lb kernel → storage worker.
    ObjectRead = 1,
    /// 2, single-shot PUT: `STAGE` and `PUBLISH` (publication still gated by the permit, SEAM-08 INV-RPC-06).
    ObjectStage = 2,
    /// 3.
    ObjectPublish = 3,
    /// 4.
    MetadataRead = 4,
    /// 5.
    ObjectDelete = 5,
    /// 6 (S4.32 slice S2, SEAM-14 §3.15 table row; the SEAM-14 owner nv-stx7's acceptance of 21 November 2026, token
    /// form owed in the docs PR), the coordinator storage kernel → one peer storage target: stage the records of one
    /// commit into the target's own allocation (SEAM-08 C4 `StageProtected`). Its ops are exactly `STAGE`; it binds a
    /// [`ReplicaWriteBinding`] (struct `0x1405`), never an object version. Only [`verify_replica_write`] accepts it;
    /// [`verify`], [`verify_bucket_admin`] and [`verify_writer_lock`] refuse it.
    ReplicaWrite = 6,
    /// 7 (S4.32 slice S2f, SEAM-14 §3.15 table row "storage kernel → peer storage, encoded record fetch"; the SEAM-08
    /// owner nv-stx8's decision of 23 November 2026, token form owed in the docs PR), the coordinator storage kernel →
    /// one peer storage holder: return the stored encoded bytes of named records (SEAM-08 C4 `FetchSource`). Its ops are
    /// exactly [`CapOps::FETCH`], never `READ`; it binds a [`PeerFetchBinding`] (struct `0x1406`) with its purpose, and
    /// is not renewable. Only [`verify_peer_fetch`] accepts it; [`verify`], [`verify_replica_write`],
    /// [`verify_bucket_admin`] and [`verify_writer_lock`] refuse it.
    PeerFetch = 7,
    /// 13, lb kernel → storage worker: create or delete one bucket (`CreateBucket` / `DeleteBucket`). Its body binds a
    /// [`BucketAdminBinding`] (struct `0x1403`) instead of the SEAM-02 `CapabilityBinding`, because a bucket has no
    /// key or generation; only [`verify_bucket_admin`] accepts it, and [`verify`] refuses it.
    BucketAdmin = 13,
    /// 14 (S4.6 tagging slice 2; SEAM-14 owner's OK of 8 November 2026, row owed in the docs PR), lb kernel → storage
    /// worker: replace or remove the tag set of one resolved object version (PutObjectTagging / DeleteObjectTagging).
    /// Its ops are exactly `TAG`; it binds the SEAM-02 `CapabilityBinding` of that version, as `ObjectDelete` does.
    ObjectMetadata = 14,
    /// 15 (S4.6 writer locks; SEAM-14 owner's OK of 9 November 2026, row owed in the docs PR), lb kernel → storage
    /// worker: acquire, heartbeat, release, reconcile or break the writer lock of one exact key (SEAM-06 §3.13,
    /// operations 58-62; 61 and 62 since slice 3). Its
    /// ops are exactly `LOCK`; it binds a [`WriterLockBinding`] (struct `0x1404`), never an object version, because
    /// storage reads the lock record in its own transaction. Only [`verify_writer_lock`] accepts it; [`verify`] and
    /// [`verify_bucket_admin`] refuse it.
    WriterLock = 15,
}

impl CapKind {
    fn from_code(c: u8) -> Option<Self> {
        Some(match c {
            1 => Self::ObjectRead,
            2 => Self::ObjectStage,
            3 => Self::ObjectPublish,
            4 => Self::MetadataRead,
            5 => Self::ObjectDelete,
            6 => Self::ReplicaWrite,
            7 => Self::PeerFetch,
            13 => Self::BucketAdmin,
            14 => Self::ObjectMetadata,
            15 => Self::WriterLock,
            _ => return None,
        })
    }

    /// The ops a token of this kind may carry (§3.15 `CapOps` table).
    pub const fn allowed_ops(self) -> CapOps {
        CapOps(match self {
            Self::ObjectRead => CapOps::READ.0 | CapOps::RECONSTRUCT.0 | CapOps::DECODE.0,
            Self::ObjectStage => CapOps::STAGE.0 | CapOps::PUBLISH.0,
            Self::ObjectPublish => CapOps::PUBLISH.0,
            Self::MetadataRead => CapOps::HEAD.0 | CapOps::LIST.0,
            // (S4.6) DELETE, alone or with RETENTION_BYPASS for a version DELETE's GOVERNANCE bypass (check_ops)
            Self::ObjectDelete => CapOps::DELETE.0 | CapOps::RETENTION_BYPASS.0,
            // S4.32 S2: a peer stage is exactly STAGE (no publication: publication is the coordinator's CP-019 transaction)
            Self::ReplicaWrite => CapOps::STAGE.0,
            // S4.32 S2f: a peer fetch is exactly FETCH (the stored bytes, never a decoded read)
            Self::PeerFetch => CapOps::FETCH.0,
            Self::BucketAdmin => CapOps::BUCKET_ADMIN.0,
            // TAG or LEGAL_HOLD, never both (check_ops; the SEAM-14 owner's condition 1 for legal hold)
            // (S4.6 Object Lock slice 2) or RETENTION, alone or with RETENTION_BYPASS
            Self::ObjectMetadata => {
                CapOps::TAG.0
                    | CapOps::LEGAL_HOLD.0
                    | CapOps::RETENTION.0
                    | CapOps::RETENTION_BYPASS.0
            }
            Self::WriterLock => CapOps::LOCK.0,
        })
    }
}

/// `CapOps` (SEAM-14 §3.15, 0.12): a u32 bitset; bits are append-only and an unknown bit is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CapOps(u32);

impl CapOps {
    /// Bit 0.
    pub const READ: Self = Self(1 << 0);
    /// Bit 1.
    pub const STAGE: Self = Self(1 << 1);
    /// Bit 2.
    pub const PUBLISH: Self = Self(1 << 2);
    /// Bit 3.
    pub const RECONSTRUCT: Self = Self(1 << 3);
    /// Bit 4.
    pub const DECODE: Self = Self(1 << 4);
    /// Bit 5.
    pub const DELETE: Self = Self(1 << 5);
    /// Bit 6.
    pub const LIST: Self = Self(1 << 6);
    /// Bit 7.
    pub const HEAD: Self = Self(1 << 7);
    /// Bit 8: create or delete a bucket (kind 13 only; the token's operation says which).
    pub const BUCKET_ADMIN: Self = Self(1 << 8);
    /// Bit 9: replace or remove one version's tag set (kind 14 only; the token's operation says which).
    pub const TAG: Self = Self(1 << 9);
    /// Bit 10: acquire, heartbeat or release one key's writer lock (kind 15 only; the token's operation says which).
    pub const LOCK: Self = Self(1 << 10);
    /// Bit 11 (S4.6 Object Lock slice 1; the SEAM-14 owner's OK of 10 November 2026): set or clear one version's legal
    /// hold (kind 14 only, alone: PutObjectLegalHold). It authorizes no read and no tag write.
    pub const LEGAL_HOLD: Self = Self(1 << 11);
    /// Bit 12 (S4.6 Object Lock slice 2, route A): set or change one version's retention (kind 14 only:
    /// PutObjectRetention). It authorizes no read, no tag and no hold write, and no GOVERNANCE weakening.
    pub const RETENTION: Self = Self(1 << 12);
    /// Bit 13 (S4.6 Object Lock slice 2): the lb authorized `s3:BypassGovernanceRetention` AND the request carried
    /// `x-amz-bypass-governance-retention: true`; only beside [`CapOps::RETENTION`], so storage never takes the bypass
    /// from the target alone (SEAM-06 §3.14.2).
    pub const RETENTION_BYPASS: Self = Self(1 << 13);
    /// Bit 14 (S4.32 slice S2f; the SEAM-08 owner nv-stx8's decision of 23 November 2026): return the stored encoded
    /// bytes of named records to a peer storage kernel (kind 7 only). It authorizes no decode, no `READ` of an object
    /// and no write.
    pub const FETCH: Self = Self(1 << 14);
    const KNOWN: u32 = 0x7FFF;

    /// The union of two sets.
    pub const fn with(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether every op of `other` is in `self`.
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// The raw bits.
    pub const fn bits(self) -> u32 {
        self.0
    }
}

/// The SEAM-14 §3.15 (0.12) device context digest: SHA-256("nvstx-cap-device-v1" ‖ node_id ‖ the device decision's
/// `AdmissionId` ‖ `service_key_spki_sha256`), first 16 bytes, over the holder's SEAM-13 `ServiceAdmissionDecision`
/// (keys 7, 30 and 33).
pub fn device_context_digest(
    node_id: &NodeId,
    device_admission: &AdmissionId,
    service_key_spki_sha256: &[u8; 32],
) -> [u8; 16] {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(DEVICE_LABEL);
    ctx.update(node_id.as_bytes());
    ctx.update(device_admission.as_bytes());
    ctx.update(service_key_spki_sha256);
    first16(ctx.finish().as_ref())
}

/// The SEAM-14 §3.12 `PolicyGuardSet` digest: the first 16 bytes of SHA-256 over the set's DM-CBE bytes.
pub fn guard_digest(set: &nv_stx_types::guard::PolicyGuardSet) -> [u8; 16] {
    first16(digest::digest(&digest::SHA256, &set.to_cbe_vec()).as_ref())
}

fn first16(d: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for (o, b) in out.iter_mut().zip(d) {
        *o = *b;
    }
    out
}

/// One session's capability MAC key (SEAM-14 §3.15.1): 32 bytes and the session's `cap_key_id`. Never logged.
pub struct SessionCapKey {
    key_id: u32,
    key: Zeroizing<[u8; 32]>,
}

/// The TLS exporter label of the capability key on mTLS sessions (SEAM-14 §3.15.1).
pub const TLS_EXPORTER_LABEL: &[u8] = b"EXPORTER-nv-stx-capability-v1";
/// HKDF `info` prefix of the Unix-domain derivation; `cap_key_id` (u32 big-endian) follows it.
pub const UDS_HKDF_INFO: &[u8] = b"nv-stx/cap-mac/v1";
/// Length of an X25519 `cap_key_share`.
pub const CAP_KEY_SHARE_LEN: usize = 32;
/// Length of a SEAM-08 HELLO nonce (`nv-stx-rpc` `hello::NONCE_LEN`). Both nonces are this long, so
/// `initiator_nonce ‖ acceptor_nonce` splits only one way: the salt and the exporter context are unambiguous.
pub const SESSION_NONCE_LEN: usize = 32;

/// The exporter context of the capability key: `initiator_nonce ‖ acceptor_nonce` (SEAM-14 §3.15.1), 64 bytes.
pub fn tls_exporter_context(
    initiator_nonce: &[u8; SESSION_NONCE_LEN],
    acceptor_nonce: &[u8; SESSION_NONCE_LEN],
) -> [u8; 2 * SESSION_NONCE_LEN] {
    let mut c = [0u8; 2 * SESSION_NONCE_LEN];
    let (a, b) = c.split_at_mut(SESSION_NONCE_LEN);
    a.copy_from_slice(initiator_nonce);
    b.copy_from_slice(acceptor_nonce);
    c
}

/// One side's ephemeral X25519 key for a Unix-domain session (SEAM-14 §3.15.1, 0.13): its public half is the HELLO
/// `cap_key_share`. Consumed by [`SessionCapKey::derive_uds`], so the private key is destroyed after one agreement.
/// No `Clone`; `Debug` shows no key.
///
/// Outside this crate's own tests a share can only be generated fresh, never built from fixed bytes:
///
/// ```
/// let share = nv_stx_auth::capability::CapKeyShare::generate().unwrap();
/// assert_eq!(share.public_share().len(), 32);
/// ```
///
/// ```compile_fail
/// // a pinned private key would lose the per-session freshness of §3.15.1 (nv-stx8's review of #524)
/// let _ = nv_stx_auth::capability::CapKeyShare::from_private_bytes(&[7u8; 32]);
/// ```
pub struct CapKeyShare {
    private: aws_lc_rs::agreement::PrivateKey,
    public: [u8; CAP_KEY_SHARE_LEN],
}

impl CapKeyShare {
    /// A fresh ephemeral share from the system CSPRNG.
    ///
    /// # Errors
    /// `CapabilityInvalid` if the provider cannot generate or encode the key (the session is not established).
    pub fn generate() -> Result<Self, AuthError> {
        let private = aws_lc_rs::agreement::PrivateKey::generate(&aws_lc_rs::agreement::X25519)
            .map_err(|_| invalid())?;
        Self::from_private(private)
    }

    /// A share from fixed private-key bytes: test vectors only (RFC 7748 §6.1), so it exists only in this crate's test
    /// build. A pinned key would lose the per-session freshness §3.15.1 relies on; production uses [`Self::generate`].
    ///
    /// # Errors
    /// `CapabilityInvalid` for bytes X25519 refuses.
    // SEAM-14 INV-AUZ-42: no production path can pin the ephemeral key (nv-stx8's review of #524)
    #[cfg(test)]
    pub(crate) fn from_private_bytes(private: &[u8]) -> Result<Self, AuthError> {
        let private = aws_lc_rs::agreement::PrivateKey::from_private_key(
            &aws_lc_rs::agreement::X25519,
            private,
        )
        .map_err(|_| invalid())?;
        Self::from_private(private)
    }

    fn from_private(private: aws_lc_rs::agreement::PrivateKey) -> Result<Self, AuthError> {
        let pk = private.compute_public_key().map_err(|_| invalid())?;
        let public: [u8; CAP_KEY_SHARE_LEN] = pk.as_ref().try_into().map_err(|_| invalid())?;
        Ok(Self { private, public })
    }

    /// The `cap_key_share` bytes this side sends in HELLO / HELLO_ACK.
    pub fn public_share(&self) -> [u8; CAP_KEY_SHARE_LEN] {
        self.public
    }
}

impl core::fmt::Debug for CapKeyShare {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // SEAM-14 INV-AUZ-42: no key material in diagnostics
        f.debug_struct("CapKeyShare").finish_non_exhaustive()
    }
}

// SEAM-18 INV-TEL-07: the ephemeral private share is key material
impl nv_stx_telemetry::scope::NeverEmit for CapKeyShare {}

impl SessionCapKey {
    /// The key the session code derived after HELLO_ACK.
    pub fn new(key_id: u32, key: [u8; 32]) -> Self {
        Self {
            key_id,
            key: Zeroizing::new(key),
        }
    }

    /// The Unix-domain session key (SEAM-14 §3.15.1, 0.13): X25519 between this side's `share` and the peer's
    /// `cap_key_share`, then `HKDF-SHA256(IKM = the shared secret, salt = initiator_nonce ‖ acceptor_nonce,
    /// info = "nv-stx/cap-mac/v1" ‖ u32 BE cap_key_id, L = 32)`. Both ends call it with the same nonces and
    /// `cap_key_id` and get the same key. `share` is consumed: its private key is destroyed after this agreement.
    ///
    /// # Errors
    /// `CapabilityInvalid` (the session is not established) for a peer share that is not 32 bytes or a small-order
    /// peer point (an all-zero shared secret, which X25519 refuses). The nonces are SEAM-08's fixed 32 bytes by type.
    pub fn derive_uds(
        share: CapKeyShare,
        peer_share: &[u8],
        initiator_nonce: &[u8; SESSION_NONCE_LEN],
        acceptor_nonce: &[u8; SESSION_NONCE_LEN],
        cap_key_id: u32,
    ) -> Result<Self, AuthError> {
        if peer_share.len() != CAP_KEY_SHARE_LEN {
            return Err(invalid());
        }
        let salt = aws_lc_rs::hkdf::Salt::new(
            aws_lc_rs::hkdf::HKDF_SHA256,
            &tls_exporter_context(initiator_nonce, acceptor_nonce),
        );
        let id = cap_key_id.to_be_bytes();
        let mut out = Zeroizing::new([0u8; 32]);
        let peer =
            aws_lc_rs::agreement::UnparsedPublicKey::new(&aws_lc_rs::agreement::X25519, peer_share);
        // SEAM-14 INV-AUZ-42: the raw shared secret lives only inside this closure and goes straight into HKDF
        aws_lc_rs::agreement::agree(&share.private, peer, invalid(), |secret| {
            salt.extract(secret)
                .expand(&[UDS_HKDF_INFO, &id], aws_lc_rs::hkdf::HKDF_SHA256)
                .and_then(|okm| okm.fill(out.as_mut_slice()))
                .map_err(|_| invalid())
        })?;
        drop(share);
        Ok(Self {
            key_id: cap_key_id,
            key: out,
        })
    }

    /// The mTLS session key (SEAM-14 §3.15.1): the 32 bytes the session code exported with label
    /// [`TLS_EXPORTER_LABEL`] and context [`tls_exporter_context`] (RFC 8446 §7.5). nv-stx-auth has no TLS edge, so the
    /// session code runs the exporter and hands the bytes here.
    pub fn from_tls_exporter(exported: [u8; 32], cap_key_id: u32) -> Self {
        Self::new(cap_key_id, exported)
    }

    /// The session's `cap_key_id`.
    pub fn key_id(&self) -> u32 {
        self.key_id
    }

    #[cfg(any(
        feature = "mint",
        feature = "mint-replica-write",
        feature = "mint-peer-fetch"
    ))]
    fn tag(&self, header: &[u8], body: &[u8]) -> hmac::Tag {
        let k = hmac::Key::new(hmac::HMAC_SHA256, self.key.as_slice());
        let mut ctx = hmac::Context::with_key(&k);
        ctx.update(MAC_DOMAIN);
        ctx.update(header);
        ctx.update(body);
        ctx.sign()
    }

    fn verify_tag(&self, header: &[u8], body: &[u8], tag: &[u8]) -> bool {
        let k = hmac::Key::new(hmac::HMAC_SHA256, self.key.as_slice());
        let mut msg = Vec::with_capacity(MAC_DOMAIN.len() + header.len() + body.len());
        msg.extend_from_slice(MAC_DOMAIN);
        msg.extend_from_slice(header);
        msg.extend_from_slice(body);
        // SEAM-14 INV-AUZ-32: constant-time comparison (step 2)
        hmac::verify(&k, &msg, tag).is_ok()
    }
}

impl core::fmt::Debug for SessionCapKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // SEAM-14 INV-AUZ-42: no key material in diagnostics
        f.debug_struct("SessionCapKey")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

// SEAM-18 INV-TEL-07: the session capability key is key material
impl nv_stx_telemetry::scope::NeverEmit for SessionCapKey {}

/// The holder a token is for (SEAM-14 §3.15, 0.12).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HolderBinding {
    /// The holder's SEAM-11 instance and its generation.
    pub instance: InstanceRef,
    /// [`device_context_digest`] of the holder; never all zero.
    pub device_context_digest: [u8; 16],
}

/// What the issuing kernel puts in a token. The binding is the kernel-built SEAM-02 `CapabilityBinding`.
#[cfg(feature = "mint")]
#[derive(Debug)]
pub struct MintRequest<'a> {
    /// Token kind.
    pub kind: CapKind,
    /// Renewable flag (bit 1).
    pub renewable: bool,
    /// Fresh CSPRNG ID, minted by the kernel.
    pub capability_id: ScopedCapabilityId,
    /// The issuing kernel's instance.
    pub issuer: InstanceRef,
    /// The holder.
    pub holder: HolderBinding,
    /// Issuer trusted time, or 0 when untrusted (OD-AUZ-05).
    pub issued_at_ms: u64,
    /// Lifetime, 1..=300,000 ms.
    pub ttl_ms: u32,
    /// The DM fields the token binds.
    pub binding: &'a CapabilityBinding,
    /// The validated principal.
    pub principal: PrincipalId,
    /// [`guard_digest`] of the decision's guard set.
    pub guard_digest: [u8; 16],
    /// The holder's current admission.
    pub admission: AdmissionRef,
    /// Ops, non-empty and within the kind's set.
    pub ops: CapOps,
    /// SEAM-05 operation fields, at most 1,024 bytes.
    pub io: Option<&'a [u8]>,
}

fn invalid() -> AuthError {
    AuthError::CapabilityInvalid
}

fn header_code() -> Result<StructCode, AuthError> {
    StructCode::new(CAP_HEADER_CODE).map_err(|_| invalid())
}

fn body_code() -> Result<StructCode, AuthError> {
    StructCode::new(CAP_BODY_CODE).map_err(|_| invalid())
}

fn check_ops(kind: CapKind, ops: CapOps) -> Result<(), AuthError> {
    if ops.0 == 0 || ops.0 & !CapOps::KNOWN != 0 || !kind.allowed_ops().contains(ops) {
        return Err(invalid());
    }
    // SEAM-14 INV-AUZ-68: a kind 14 token is a tag write or a legal-hold write, never both (owner's condition 1)
    // (S4.6 Object Lock slice 2) or a retention write, RETENTION alone or RETENTION | RETENTION_BYPASS: the bypass bit
    // never rides alone or beside a tag or hold write
    if kind == CapKind::ObjectMetadata
        && ops != CapOps::TAG
        && ops != CapOps::LEGAL_HOLD
        && ops != CapOps::RETENTION
        && ops != CapOps::RETENTION.with(CapOps::RETENTION_BYPASS)
    {
        return Err(invalid());
    }
    // SEAM-14 INV-AUZ-68: (S4.6, SEAM-06 §3.14.2) an ObjectDelete token is DELETE, or DELETE | RETENTION_BYPASS for a
    // version DELETE whose GOVERNANCE bypass was allowed; the bypass bit never rides alone
    if kind == CapKind::ObjectDelete
        && ops != CapOps::DELETE
        && ops != CapOps::DELETE.with(CapOps::RETENTION_BYPASS)
    {
        return Err(invalid());
    }
    Ok(())
}

/// The DM-CBE `CapHeader` both minters write, after the shared field checks (ops for the kind, a non-zero device
/// digest). Shared with `mint_replica_write` (feature `mint-replica-write`) and `mint_peer_fetch` (feature
/// `mint-peer-fetch`), each of which exposes no other minter.
#[cfg(any(
    feature = "mint",
    feature = "mint-replica-write",
    feature = "mint-peer-fetch"
))]
#[allow(
    clippy::too_many_arguments,
    reason = "the header's fields in their declared order, shared by mint, mint_bucket_admin, mint_replica_write and mint_peer_fetch"
)]
fn encode_header(
    kind: CapKind,
    renewable: bool,
    capability_id: &ScopedCapabilityId,
    issuer: &InstanceRef,
    holder: &HolderBinding,
    key: &SessionCapKey,
    issued_at_ms: u64,
    ttl_ms: u32,
    ops: CapOps,
) -> Result<Vec<u8>, AuthError> {
    check_ops(kind, ops)?;
    // SEAM-14 INV-AUZ-31: the holder's device context is bound; an empty one binds nothing
    if holder.device_context_digest == [0u8; 16] {
        return Err(invalid());
    }
    let mut h = Writer::new();
    h.struct_header(header_code()?, 1);
    h.u8(CAPABILITY_VERSION);
    h.u8(kind as u8);
    h.u16(if renewable { 0b10 } else { 0 });
    capability_id.encode(&mut h);
    h.option::<ScopedCapabilityId>(None);
    issuer.encode(&mut h);
    holder.instance.encode(&mut h);
    h.raw(&holder.device_context_digest);
    h.u32(key.key_id);
    h.u64(issued_at_ms);
    h.u32(ttl_ms);
    Ok(h.into_bytes())
}

/// Builds a token under `key`.
///
/// # Errors
/// `AUZ_CAPABILITY_INVALID` when a field is out of its bounds (ttl, ops for the kind, an all-zero device digest, `io`
/// above 1,024 bytes, a key that is not the session's), or when the token would exceed 4,096 bytes: the issuer never
/// sends what a holder refuses.
// SEAM-14 INV-AUZ-34: only the kernel mints (feature `mint`, SEAM-01 [mint] "*/mint"); it alone builds the binding
#[cfg(feature = "mint")]
pub fn mint(req: &MintRequest<'_>, key: &SessionCapKey) -> Result<Vec<u8>, AuthError> {
    if req.ttl_ms == 0 || req.ttl_ms > MAX_TTL_MS {
        return Err(invalid());
    }
    // a BucketAdmin token binds a bucket, never an object version (mint_bucket_admin); a WriterLock token binds a
    // lock identity (mint_writer_lock); a ReplicaWrite token binds a peer stage (mint_replica_write); a PeerFetch token
    // binds a peer fetch (mint_peer_fetch)
    if matches!(
        req.kind,
        CapKind::BucketAdmin | CapKind::WriterLock | CapKind::ReplicaWrite | CapKind::PeerFetch
    ) {
        return Err(invalid());
    }
    let header = encode_header(
        req.kind,
        req.renewable,
        &req.capability_id,
        &req.issuer,
        &req.holder,
        key,
        req.issued_at_ms,
        req.ttl_ms,
        req.ops,
    )?;

    let mut b = Writer::new();
    b.struct_header(body_code()?, 1);
    req.binding.encode_cbe(&mut b);
    req.principal.encode(&mut b);
    b.raw(&req.guard_digest);
    req.admission.encode(&mut b);
    b.u32(req.ops.0);
    match req.io {
        None => b.u8(0),
        Some(io) => {
            if io.len() > MAX_IO_LEN {
                return Err(invalid());
            }
            b.u8(1);
            b.bytes16(io).map_err(|_| invalid())?;
        }
    }
    ExtensionContext::empty().encode(&mut b);
    let body = b.into_bytes();

    let tag = key.tag(&header, &body);
    let mut out = Vec::with_capacity(header.len() + body.len() + TAG_LEN);
    out.extend_from_slice(&header);
    out.extend_from_slice(&body);
    out.extend_from_slice(tag.as_ref());
    // SEAM-14 INV-AUZ-31: the issuer never sends what the holder refuses (step 1 bound)
    if out.len() > MAX_TOKEN_LEN {
        return Err(invalid());
    }
    Ok(out)
}

/// A decoded header (step 1), before the MAC is checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapHeader {
    /// Kind.
    pub kind: CapKind,
    /// Renewable flag.
    pub renewable: bool,
    /// Token ID.
    pub capability_id: ScopedCapabilityId,
    /// Issuer.
    pub issuer: InstanceRef,
    /// Holder.
    pub holder: HolderBinding,
    /// The carrying session's `cap_key_id`.
    pub session_key_id: u32,
    /// Issuer trusted time, or 0.
    pub issued_at_ms: u64,
    /// Lifetime.
    pub ttl_ms: u32,
}

/// A decoded body (step 1): the binding is a claim, compared and never converted (SEAM-02 INV-DM-32).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapBodyClaim {
    /// The binding as claimed by the token.
    pub binding: CapabilityBindingClaim,
    /// Principal.
    pub principal: PrincipalId,
    /// Guard set digest.
    pub guard_digest: [u8; 16],
    /// Holder admission.
    pub admission: AdmissionRef,
    /// Ops.
    pub ops: CapOps,
    /// SEAM-05 operation fields.
    pub io: Option<Vec<u8>>,
}

fn dm(e: DomainError) -> AuthError {
    let _ = e;
    invalid()
}

fn decode_header(r: &mut Reader<'_>) -> Result<CapHeader, AuthError> {
    if r.struct_header(header_code()?).map_err(dm)? != 1
        || r.u8().map_err(dm)? != CAPABILITY_VERSION
    {
        return Err(invalid());
    }
    let kind = CapKind::from_code(r.u8().map_err(dm)?).ok_or_else(invalid)?;
    let flags = r.u16().map_err(dm)?;
    // attenuation is not in this version: bit 0 and a parent are refused, like any unknown bit
    if flags & !0b10 != 0 {
        return Err(invalid());
    }
    let capability_id = ScopedCapabilityId::decode(r).map_err(dm)?;
    if r.option::<ScopedCapabilityId>().map_err(dm)?.is_some() {
        return Err(invalid());
    }
    let issuer = InstanceRef::decode(r).map_err(dm)?;
    let instance = InstanceRef::decode(r).map_err(dm)?;
    let device_context_digest = r.array::<16>().map_err(dm)?;
    if device_context_digest == [0u8; 16] {
        return Err(invalid());
    }
    let session_key_id = r.u32().map_err(dm)?;
    let issued_at_ms = r.u64().map_err(dm)?;
    let ttl_ms = r.u32().map_err(dm)?;
    if ttl_ms == 0 || ttl_ms > MAX_TTL_MS {
        return Err(invalid());
    }
    Ok(CapHeader {
        kind,
        renewable: flags & 0b10 != 0,
        capability_id,
        issuer,
        holder: HolderBinding {
            instance,
            device_context_digest,
        },
        session_key_id,
        issued_at_ms,
        ttl_ms,
    })
}

fn decode_body(r: &mut Reader<'_>, kind: CapKind) -> Result<CapBodyClaim, AuthError> {
    if r.struct_header(body_code()?).map_err(dm)? != 1 {
        return Err(invalid());
    }
    // SEAM-14 INV-AUZ-68: only an ObjectRead body, or (S6.23 D2-3) an ObjectDelete body, which storage admits only to
    // withdraw the key's given-up records, may name the current version unresolved; every other kind refuses the
    // all-zero generation at decode
    let binding = if matches!(kind, CapKind::ObjectRead | CapKind::ObjectDelete) {
        CapabilityBindingClaim::decode_object_read(r)
    } else {
        CapabilityBindingClaim::decode(r)
    }
    .map_err(dm)?;
    let principal = PrincipalId::decode(r).map_err(dm)?;
    let guard_digest = r.array::<16>().map_err(dm)?;
    let admission = AdmissionRef::decode(r).map_err(dm)?;
    let ops = CapOps(r.u32().map_err(dm)?);
    check_ops(kind, ops)?;
    let io = match r.u8().map_err(dm)? {
        0 => None,
        1 => {
            let b = r.bytes16().map_err(dm)?;
            if b.len() > MAX_IO_LEN {
                return Err(invalid());
            }
            Some(b.to_vec())
        }
        _ => return Err(invalid()),
    };
    // SEAM-02 INV-DM-10: an extension entry this version cannot carry is refused, never skipped
    ExtensionContext::decode(r).map_err(dm)?;
    Ok(CapBodyClaim {
        binding,
        principal,
        guard_digest,
        admission,
        ops,
        io,
    })
}

/// The holder's view of itself and its session (§3.15 steps 2-4).
#[derive(Debug)]
pub struct HolderContext<'a> {
    /// The receiving session's key.
    pub key: &'a SessionCapKey,
    /// This worker's instance and current generation (from its session HELLO).
    pub instance: InstanceRef,
    /// This worker's [`device_context_digest`].
    pub device_context_digest: [u8; 16],
    /// Now, on this worker's monotonic clock (ns).
    pub now_ns: u64,
    /// Trusted wall time (ms) when both sides have it.
    pub trusted_now_ms: Option<u64>,
}

/// The request the holder is about to execute (§3.15 step 5).
#[derive(Debug)]
pub struct RequestFacts<'a> {
    /// Tenant, namespace, bucket and exact key.
    pub object: &'a ObjectIdentity,
    /// The internal generation the request names, or [`BoundGeneration::UnresolvedCurrent`] for a read of the current
    /// version the holder resolves itself (B3). Step 5 compares it by equality: an unresolved claim admits only an
    /// unresolved request, and a resolved claim only its own generation.
    pub generation: BoundGeneration,
    /// The byte range the request touches.
    pub range: ByteRange,
    /// The operation.
    pub operation: OperationCode,
    /// The ops the request needs.
    pub ops: CapOps,
}

/// Step 6 and step 7 inputs the holder reads from current authority. An error is a failed read and refuses (fail
/// closed); only an explicit `Current` / `false` passes.
pub trait CurrencyCheck {
    /// Admission, policy generation and guard digest, and the writer fence where present, are current.
    ///
    /// # Errors
    /// A failed read of current authority.
    fn is_current(&self, header: &CapHeader, body: &CapBodyClaim) -> Result<bool, AuthError>;
    /// The token is on the session's revocation list.
    ///
    /// # Errors
    /// A failed read of the revocation list.
    fn is_revoked(&self, id: &ScopedCapabilityId) -> Result<bool, AuthError>;
}

/// A refusal, with the step 3a security-event marker (SEAM-18).
///
/// The consumer audits **every** `CapabilityInvalid` refusal (SEAM-08 §3.8, §7), not only the marked ones:
/// `security_event` singles out step 3a (a token for another holder or device), which is also never presented again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refusal {
    /// The §6 code.
    pub error: AuthError,
    /// Step 3a: a token for another worker or device was presented; audit it and never present it again.
    pub security_event: bool,
}

impl From<AuthError> for Refusal {
    fn from(error: AuthError) -> Self {
        Self {
            error,
            security_event: false,
        }
    }
}

/// The per-session first-seen table of step 4. Bounded; an unexpired entry is never evicted, and a full table refuses
/// a new token (an evicted entry would restart a token's lifetime on re-presentation).
///
/// Residual, stated rather than hidden: an *expired* entry is reclaimed when room is needed, so a token re-presented
/// after its entry was reclaimed starts a new first-sight window. Only the session peer can present a token MACed
/// under the session key, and that peer is the issuer, which can mint a fresh one anyway; with trusted time on both
/// sides the `issued_at_ms + ttl_ms` check of step 4 still refuses it, and session teardown ends every token
/// (§3.15.1). So this widens nothing an issuer could not do; it is not a replay path for a third party.
#[derive(Debug)]
pub struct SeenTable {
    first_seen: HashMap<[u8; 16], (u64, u64)>,
    max: usize,
}

impl SeenTable {
    /// A table for at most `max` live tokens.
    pub fn new(max: usize) -> Self {
        Self {
            first_seen: HashMap::new(),
            max,
        }
    }

    /// Records the token at first sight and returns its first-seen time; expired entries are reclaimed only when the
    /// table is full (one walk per fill, not one per new token).
    fn first_seen(
        &mut self,
        id: &ScopedCapabilityId,
        now_ns: u64,
        ttl_ms: u32,
    ) -> Result<u64, AuthError> {
        let key = *id.as_bytes();
        if let Some((first, _)) = self.first_seen.get(&key) {
            return Ok(*first);
        }
        if self.first_seen.len() >= self.max {
            self.first_seen.retain(|_, (_, expires)| *expires > now_ns);
        }
        // SEAM-14 INV-AUZ-32: fail closed rather than evict a live entry
        if self.first_seen.len() >= self.max {
            return Err(invalid());
        }
        let expires = now_ns.saturating_add(u64::from(ttl_ms).saturating_mul(1_000_000));
        self.first_seen.insert(key, (now_ns, expires));
        Ok(now_ns)
    }

    /// Entries held: the live ones, and expired ones not yet reclaimed (they go when room is needed).
    pub fn len(&self) -> usize {
        self.first_seen.len()
    }

    /// Whether no entry is held.
    pub fn is_empty(&self) -> bool {
        self.first_seen.is_empty()
    }
}

/// The head verification's proof that a `STAGE` token passed every step on this session (SEAM-14 0.25 §3.15 "The
/// `PUBLISH` re-run"; the API is named in SEAM-14 0.29, nv-stx7, pending). It binds the token's `capability_id`, the
/// session's `cap_key_id` and the execution the holder drew for the stream, and [`reverify_publish`] consumes it.
///
/// Opaque: no public constructor, not `Clone` or `Copy`, no serde. Only this module's core mints one, and only from a
/// head verification ([`VerifiedCapability::take_stage_pass`]); so no path reaches the re-run, which skips step 4,
/// without a head verify that ran it.
#[derive(Debug)]
pub struct StagePass {
    capability_id: ScopedCapabilityId,
    session_key_id: u32,
    execution: ExecutionGeneration,
}

/// What a head verification of a `STAGE` request records before the holder binds its execution.
#[derive(Debug)]
struct StageSeed {
    capability_id: ScopedCapabilityId,
    session_key_id: u32,
}

/// A token that passed every step. Built only by [`verify`] and [`reverify_publish`]; not `Clone` (SEAM-14 §3.15 value
/// rule).
#[derive(Debug)]
pub struct VerifiedCapability {
    header: CapHeader,
    body: CapBodyClaim,
    stage_pass: Option<StageSeed>,
}

impl VerifiedCapability {
    /// The verified header.
    pub fn header(&self) -> &CapHeader {
        &self.header
    }

    /// The verified body; its binding is a claim the holder already checked against the request.
    pub fn body(&self) -> &CapBodyClaim {
        &self.body
    }

    /// Moves out the [`StagePass`] a head verification of a `STAGE` request recorded, bound to `execution`, the
    /// generation the holder drew for the new execution (SEAM-08 §3.9: after the §3.8 checks and the dedupe). `Some`
    /// exactly once; `None` for any other verification (a `READ` head, a `PUBLISH` re-run) and for a second take.
    pub fn take_stage_pass(&mut self, execution: ExecutionGeneration) -> Option<StagePass> {
        self.stage_pass.take().map(|s| StagePass {
            capability_id: s.capability_id,
            session_key_id: s.session_key_id,
            execution,
        })
    }
}

/// Which run of the §3.15 steps the core performs.
enum Phase<'a> {
    /// The head: steps 1-7, step 4 against the session's first-seen table.
    Head { seen: &'a mut SeenTable },
    /// The `PUBLISH` re-run in the same execution (SEAM-14 0.25): the pass, then steps 1, 2, 3a, 3b, 5, 6 and 7,
    /// never step 4 and no first-seen table.
    PublishRerun {
        pass: &'a StagePass,
        presenting: ExecutionGeneration,
    },
}

/// SEAM-14 §3.15 verification at the holder, steps 1-7 in order; the first failure refuses with no partial result.
/// A `STAGE` request records a [`StagePass`] in the result ([`VerifiedCapability::take_stage_pass`]).
///
/// # Errors
/// Step 1, 2, 3a, 4, 5, 7: `AUZ_CAPABILITY_INVALID` (3a with `security_event`); step 3b, 6: `AUZ_STALE_GENERATION`;
/// a failed read in step 6 or 7 refuses with that error.
pub fn verify(
    token: &[u8],
    holder: &HolderContext<'_>,
    request: &RequestFacts<'_>,
    currency: &dyn CurrencyCheck,
    seen: &mut SeenTable,
) -> Result<VerifiedCapability, Refusal> {
    run(token, holder, request, currency, Phase::Head { seen })
}

/// SEAM-14 0.25 §3.15 "The `PUBLISH` re-run" at the holder (API in SEAM-14 0.29, nv-stx7, pending): the token the
/// head verified, presented again at publication in the same execution. It consumes `pass`, and every refusal is final.
///
/// Order: step 1 (the bounded decode); the pass (the token's `capability_id`, this session's `cap_key_id` and
/// `presenting` must all equal the pass's, else `AUZ_CAPABILITY_INVALID` with `security_event`); the request's ops must
/// be exactly `PUBLISH`; then steps 2, 3a, 3b, 5, 6 and 7. Step 4 is never run (it ran once at first sight, at the
/// head), and no first-seen table is read: a body that streams past `ttl_ms` still publishes, and authority at
/// publication rests on steps 5-7 (and SEAM-05 G2). Step 7 reads `currency`'s live revocation list.
///
/// A refusal is final: the pass moves into the call, and `StagePass` is not `Clone`, so it cannot be presented twice:
///
/// ```compile_fail,E0382
/// use nv_stx_auth::capability::{CurrencyCheck, HolderContext, RequestFacts, StagePass, reverify_publish};
/// use nv_stx_types::generation::ExecutionGeneration;
/// fn twice(
///     t: &[u8], p: StagePass, e: ExecutionGeneration, h: &HolderContext<'_>, r: &RequestFacts<'_>,
///     c: &impl CurrencyCheck,
/// ) {
///     let _ = reverify_publish(t, p, e, h, r, c);
///     let _ = reverify_publish(t, p, e, h, r, c);
/// }
/// ```
///
/// The twin with one presentation compiles:
///
/// ```
/// use nv_stx_auth::capability::{CurrencyCheck, HolderContext, RequestFacts, StagePass, reverify_publish};
/// use nv_stx_types::generation::ExecutionGeneration;
/// fn once(
///     t: &[u8], p: StagePass, e: ExecutionGeneration, h: &HolderContext<'_>, r: &RequestFacts<'_>,
///     c: &impl CurrencyCheck,
/// ) {
///     let _ = reverify_publish(t, p, e, h, r, c);
/// }
/// ```
///
/// # Errors
/// A pass mismatch, ops other than `PUBLISH`, step 1, 2, 3a, 5, 7: `AUZ_CAPABILITY_INVALID`; step 3b, 6:
/// `AUZ_STALE_GENERATION`; a failed read in step 6 or 7 refuses with that error.
pub fn reverify_publish(
    token: &[u8],
    pass: StagePass,
    presenting: ExecutionGeneration,
    holder: &HolderContext<'_>,
    request: &RequestFacts<'_>,
    currency: &impl CurrencyCheck,
) -> Result<VerifiedCapability, Refusal> {
    reverify_publish_attempt(token, &pass, presenting, holder, request, currency)
}

/// [`reverify_publish`] for one publication attempt, with the pass borrowed (SEAM-14 owner ruling (i), nv-stx7, 7
/// November 2026; the D36 permit-view fold): the re-run runs inside each publication-transaction attempt at that
/// attempt's start timestamp, before its first write, and repeats on every conflict attempt. A conflict never consumes
/// the pass; the caller drops it once the publication commits, is refused or ends ambiguous. A re-run on a retry is
/// not a replay: step 4 ran once at the head, and no first-seen table is read here. The order and every check are
/// [`reverify_publish`]'s.
///
/// # Errors
/// As [`reverify_publish`].
pub fn reverify_publish_attempt(
    token: &[u8],
    pass: &StagePass,
    presenting: ExecutionGeneration,
    holder: &HolderContext<'_>,
    request: &RequestFacts<'_>,
    currency: &impl CurrencyCheck,
) -> Result<VerifiedCapability, Refusal> {
    run(
        token,
        holder,
        request,
        currency,
        Phase::PublishRerun { pass, presenting },
    )
}

/// The one implementation of the §3.15 steps; [`verify`] and [`reverify_publish`] are its only callers.
fn run(
    token: &[u8],
    holder: &HolderContext<'_>,
    request: &RequestFacts<'_>,
    currency: &dyn CurrencyCheck,
    phase: Phase<'_>,
) -> Result<VerifiedCapability, Refusal> {
    // step 1: bounded decode, before any parsing
    if token.len() > MAX_TOKEN_LEN || token.len() < TAG_LEN {
        return Err(invalid().into());
    }
    let mut r = Reader::new(token);
    let header = decode_header(&mut r)?;
    // a BucketAdmin token binds no object: only verify_bucket_admin accepts it; a WriterLock token neither: only
    // verify_writer_lock accepts it (SEAM-14 owner's condition, 9 November 2026); a ReplicaWrite token neither: only
    // verify_replica_write accepts it (S4.32 S2); a PeerFetch token neither: only verify_peer_fetch accepts it (S2f)
    if matches!(
        header.kind,
        CapKind::BucketAdmin | CapKind::WriterLock | CapKind::ReplicaWrite | CapKind::PeerFetch
    ) {
        return Err(invalid().into());
    }
    let header_end = token.len() - r.remaining();
    let body = decode_body(&mut r, header.kind)?;
    let body_end = token.len() - r.remaining();
    let tag = r.take(TAG_LEN).map_err(dm)?;
    r.finish().map_err(dm)?;
    let seen = match phase {
        Phase::Head { seen } => Some(seen),
        Phase::PublishRerun { pass, presenting } => {
            // SEAM-14 INV-AUZ-32: the re-run is the same token, on the same session, in the same execution; anything
            // else presented a pass that is not its own, a security event (as step 3a)
            if pass.capability_id != header.capability_id
                || pass.session_key_id != holder.key.key_id
                || pass.session_key_id != header.session_key_id
                || pass.execution != presenting
            {
                return Err(Refusal {
                    error: invalid(),
                    security_event: true,
                });
            }
            // SEAM-14 INV-AUZ-32: the re-run authorizes publication only, never more staging
            if request.ops != CapOps::PUBLISH {
                return Err(invalid().into());
            }
            None
        }
    };
    let head = seen.is_some();
    session_steps(token, header_end, body_end, tag, &header, holder, seen)?;
    // step 5: the request lies within the token
    let claim = &body.binding;
    if claim.object != *request.object
        || claim.generation != request.generation
        || !within(request.range, claim.range)
        || claim.operation != request.operation
        || !body.ops.contains(request.ops)
        || request.ops.bits() == 0
    {
        return Err(invalid().into());
    }
    // step 6: admission, policy, guard digest and fence current; a failed read refuses
    if !currency.is_current(&header, &body)? {
        return Err(AuthError::StaleGeneration.into());
    }
    // step 7: not revoked; a failed read refuses
    if currency.is_revoked(&header.capability_id)? {
        return Err(invalid().into());
    }
    // the head of a STAGE request records the proof its PUBLISH re-run needs; nothing else does
    let stage_pass = (head && request.ops.contains(CapOps::STAGE)).then_some(StageSeed {
        capability_id: header.capability_id,
        session_key_id: header.session_key_id,
    });
    Ok(VerifiedCapability {
        header,
        body,
        stage_pass,
    })
}

/// Steps 2, 3a, 3b and (with a first-seen table) 4, shared by every kind's verification.
fn session_steps(
    token: &[u8],
    header_end: usize,
    body_end: usize,
    tag: &[u8],
    header: &CapHeader,
    holder: &HolderContext<'_>,
    seen: Option<&mut SeenTable>,
) -> Result<(), Refusal> {
    // step 2: the MAC under this session's key, constant time
    let (h, rest) = token.split_at(header_end);
    let (b, _) = rest.split_at(body_end - header_end);
    if header.session_key_id != holder.key.key_id || !holder.key.verify_tag(h, b, tag) {
        return Err(invalid().into());
    }
    // step 3a: this worker and its device context; a mismatch is a security event
    if header.holder.instance.id != holder.instance.id
        || header.holder.device_context_digest != holder.device_context_digest
    {
        return Err(Refusal {
            error: invalid(),
            security_event: true,
        });
    }
    // step 3b: the holder's current instance generation
    if header.holder.instance.generation != holder.instance.generation {
        return Err(AuthError::StaleGeneration.into());
    }
    // step 4 (the head only; SEAM-14 0.25: the PUBLISH re-run never repeats it): lifetime from first sight on this
    // worker's monotonic clock, and trusted time when both sides have it
    if let Some(seen) = seen {
        let first = seen.first_seen(&header.capability_id, holder.now_ns, header.ttl_ms)?;
        let ttl_ns = u64::from(header.ttl_ms).saturating_mul(1_000_000);
        if holder.now_ns.saturating_sub(first) > ttl_ns {
            return Err(invalid().into());
        }
        let trusted_expired = holder.trusted_now_ms.is_some_and(|now_ms| {
            header.issued_at_ms != 0
                && header.issued_at_ms.saturating_add(u64::from(header.ttl_ms)) < now_ms
        });
        if trusted_expired {
            return Err(invalid().into());
        }
    }
    Ok(())
}

fn within(inner: ByteRange, outer: ByteRange) -> bool {
    outer.start() <= inner.start() && inner.end_exclusive() <= outer.end_exclusive()
}

// ---------------------------------------------------------------------------------------------------------------
// Kind 13, BucketAdmin (bucket ops PR2b): the token that lets one storage worker create (or, with PR2c, delete) one
// bucket. The header, the MAC, the holder, the lifetime and the revocation steps are the object kinds' own; only the
// binding differs, because a bucket has no key, generation or byte range.
// ---------------------------------------------------------------------------------------------------------------

/// DM-CBE struct code of `BucketAdminBinding v1` (SEAM-14 block, first code of the reserved `0x1403-0x14FF` range).
pub const BUCKET_ADMIN_BINDING_CODE: u16 = 0x1403;
/// Schema version of `BucketAdminBinding`.
pub const BUCKET_ADMIN_BINDING_VERSION: u16 = 1;
/// S3 bucket names are 3-63 bytes (SEAM-02 §3.3); a binding never carries more.
pub const MAX_BUCKET_NAME_LEN: usize = 63;

/// The bucket a `BucketAdmin` token names.
#[derive(Clone, PartialEq, Eq)]
pub enum BucketAdminTarget {
    /// `CreateBucket` of this name (wire tag 1). Storage mints the `BucketId`, so the request can name only the name.
    Create {
        /// The exact name bytes from the request path (1-63 bytes; the full S3 rule is checked by the parser and by
        /// CP-019 before any write).
        name: Vec<u8>,
    },
    /// `DeleteBucket` of this bucket (wire tag 2), resolved by the issuer's policy read.
    Delete {
        /// The bucket.
        bucket: BucketId,
    },
    /// (S1.14 task 3, pilot allocation: wire tag 3, no payload; the SEAM-14 §3.15 row is owed in lane nv-stx's docs
    /// PR) `CreateTenantPrincipal` (operation 55) in the binding's namespace. It names nothing else: storage mints the
    /// principal, the credential, the access key ID and the secret, so the request can name none of them. Kind 13 is
    /// the narrowest existing kind: an owner-only administrative write on the namespace target with no object,
    /// generation or byte range, exactly CreateBucket's shape (SEAM-14 OD-AUZ-30).
    CreatePrincipal,
    /// (S4.7, WP-D3-07 task 2, pilot allocation: wire tag 4, no payload; the SEAM-14 §3.15 row is owed in the docs PR)
    /// One of the four namespace identity-mapping operations (65-68, the binding's operation says which) on the
    /// binding's namespace SID realm (§3.14). Like `CreatePrincipal` it names nothing but the namespace: the subject,
    /// the SID and a listing's cursor are the request's, which storage takes from the `Dispatch` target after this
    /// token verified, and CP-019 resolves them only inside the binding's namespace (an `IdentityAdmin` scope).
    IdentityAdmin,
    /// (S4.7, WP-D3-07, pilot allocation: wire tag 5, no payload; the SEAM-14 §3.15 row is owed in the docs PR) One of
    /// the three namespace folder-security operations (69-71, the binding's operation says which) on the binding's
    /// namespace FolderSecurity and SecurityDescriptor records (§3.14). Like `IdentityAdmin` it names nothing but the
    /// namespace: the bucket name, the exact prefix and the descriptor bytes are the request's, which storage takes from
    /// the `Dispatch` target after this token verified, and CP-019 resolves them only inside the binding's namespace (a
    /// `FolderSecurityAdmin` scope).
    FolderSecurity,
}

impl core::fmt::Debug for BucketAdminTarget {
    /// The name is tenant data: only its length shows (MVP §16 L1089).
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Create { name } => write!(f, "Create(<name len={}>)", name.len()),
            Self::Delete { bucket } => f.debug_tuple("Delete").field(bucket).finish(),
            Self::CreatePrincipal => f.write_str("CreatePrincipal"),
            Self::IdentityAdmin => f.write_str("IdentityAdmin"),
            Self::FolderSecurity => f.write_str("FolderSecurity"),
        }
    }
}

/// What a `BucketAdmin` token binds (struct `0x1403` v1, the first field of its `CapBody`): the namespace, the target,
/// the operation (SEAM-07 §3.9: `CreateBucket` 2, `DeleteBucket` 3), the worker and the policy generation. Decoded at
/// the holder as a claim and compared field by field with the request ([`verify_bucket_admin`] step 5) and with the
/// worker's re-minted context; it authorizes nothing by itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BucketAdminBinding {
    /// Tenant and namespace.
    pub scope: NamespaceScope,
    /// The bucket.
    pub target: BucketAdminTarget,
    /// The operation.
    pub operation: OperationCode,
    /// The worker the token is for.
    pub worker: ServiceInstanceRef,
    /// The namespace policy generation of the decision.
    pub policy: PolicyGeneration,
}

fn bucket_binding_code() -> Result<StructCode, AuthError> {
    StructCode::new(BUCKET_ADMIN_BINDING_CODE).map_err(|_| invalid())
}

impl BucketAdminBinding {
    #[cfg(feature = "mint")]
    fn encode(&self, w: &mut Writer) -> Result<(), AuthError> {
        w.struct_header(bucket_binding_code()?, BUCKET_ADMIN_BINDING_VERSION);
        self.scope.encode(w);
        match &self.target {
            BucketAdminTarget::Create { name } => {
                if name.is_empty() || name.len() > MAX_BUCKET_NAME_LEN {
                    return Err(invalid());
                }
                w.u8(1);
                w.bytes16(name).map_err(|_| invalid())?;
            }
            BucketAdminTarget::Delete { bucket } => {
                w.u8(2);
                bucket.encode(w);
            }
            BucketAdminTarget::CreatePrincipal => w.u8(3),
            BucketAdminTarget::IdentityAdmin => w.u8(4),
            BucketAdminTarget::FolderSecurity => w.u8(5),
        }
        self.operation.encode(w);
        self.worker.encode(w);
        self.policy.encode(w);
        Ok(())
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, AuthError> {
        if r.struct_header(bucket_binding_code()?).map_err(dm)? != BUCKET_ADMIN_BINDING_VERSION {
            return Err(invalid());
        }
        let scope = NamespaceScope::decode(r).map_err(dm)?;
        let target = match r.u8().map_err(dm)? {
            1 => {
                let name = r.bytes16().map_err(dm)?;
                if name.is_empty() || name.len() > MAX_BUCKET_NAME_LEN {
                    return Err(invalid());
                }
                BucketAdminTarget::Create {
                    name: name.to_vec(),
                }
            }
            2 => BucketAdminTarget::Delete {
                bucket: BucketId::decode(r).map_err(dm)?,
            },
            3 => BucketAdminTarget::CreatePrincipal,
            4 => BucketAdminTarget::IdentityAdmin,
            5 => BucketAdminTarget::FolderSecurity,
            _ => return Err(invalid()),
        };
        Ok(Self {
            scope,
            target,
            operation: OperationCode::decode(r).map_err(dm)?,
            worker: ServiceInstanceRef::decode(r).map_err(dm)?,
            policy: PolicyGeneration::decode(r).map_err(dm)?,
        })
    }
}

/// What the issuing kernel puts in a `BucketAdmin` token. The binding's fields come from the kernel-minted context
/// (and, for `Create`, the request's name); only the kernel enables `mint`.
#[cfg(feature = "mint")]
#[derive(Debug)]
pub struct BucketMintRequest<'a> {
    /// Fresh CSPRNG ID, minted by the kernel.
    pub capability_id: ScopedCapabilityId,
    /// The issuing kernel's instance.
    pub issuer: InstanceRef,
    /// The holder.
    pub holder: HolderBinding,
    /// Issuer trusted time, or 0 when untrusted (OD-AUZ-05).
    pub issued_at_ms: u64,
    /// Lifetime, 1..=300,000 ms.
    pub ttl_ms: u32,
    /// What the token binds.
    pub binding: &'a BucketAdminBinding,
    /// The validated principal.
    pub principal: PrincipalId,
    /// [`guard_digest`] of the decision's guard set.
    pub guard_digest: [u8; 16],
    /// The holder's current admission.
    pub admission: AdmissionRef,
}

/// Builds a `BucketAdmin` (kind 13) token under `key`: ops exactly `BUCKET_ADMIN`, no `io`, not renewable.
///
/// # Errors
/// `AUZ_CAPABILITY_INVALID` for a field out of its bounds (ttl, an all-zero device digest, a name of 0 or more than 63
/// bytes) or a token above 4,096 bytes.
// SEAM-14 INV-AUZ-34: only the kernel mints (feature `mint`, SEAM-01 [mint] "*/mint")
#[cfg(feature = "mint")]
pub fn mint_bucket_admin(
    req: &BucketMintRequest<'_>,
    key: &SessionCapKey,
) -> Result<Vec<u8>, AuthError> {
    if req.ttl_ms == 0 || req.ttl_ms > MAX_TTL_MS {
        return Err(invalid());
    }
    let header = encode_header(
        CapKind::BucketAdmin,
        false,
        &req.capability_id,
        &req.issuer,
        &req.holder,
        key,
        req.issued_at_ms,
        req.ttl_ms,
        CapOps::BUCKET_ADMIN,
    )?;
    let mut b = Writer::new();
    b.struct_header(body_code()?, 1);
    req.binding.encode(&mut b)?;
    req.principal.encode(&mut b);
    b.raw(&req.guard_digest);
    req.admission.encode(&mut b);
    b.u32(CapOps::BUCKET_ADMIN.0);
    b.u8(0);
    ExtensionContext::empty().encode(&mut b);
    let body = b.into_bytes();
    let tag = key.tag(&header, &body);
    let mut out = Vec::with_capacity(header.len() + body.len() + TAG_LEN);
    out.extend_from_slice(&header);
    out.extend_from_slice(&body);
    out.extend_from_slice(tag.as_ref());
    // SEAM-14 INV-AUZ-31: the issuer never sends what the holder refuses (step 1 bound)
    if out.len() > MAX_TOKEN_LEN {
        return Err(invalid());
    }
    Ok(out)
}

/// A decoded `BucketAdmin` body (step 1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BucketBodyClaim {
    /// The binding as claimed by the token.
    pub binding: BucketAdminBinding,
    /// Principal.
    pub principal: PrincipalId,
    /// Guard set digest.
    pub guard_digest: [u8; 16],
    /// Holder admission.
    pub admission: AdmissionRef,
    /// Ops (exactly `BUCKET_ADMIN`).
    pub ops: CapOps,
}

fn decode_bucket_body(r: &mut Reader<'_>) -> Result<BucketBodyClaim, AuthError> {
    if r.struct_header(body_code()?).map_err(dm)? != 1 {
        return Err(invalid());
    }
    let binding = BucketAdminBinding::decode(r)?;
    let principal = PrincipalId::decode(r).map_err(dm)?;
    let guard_digest = r.array::<16>().map_err(dm)?;
    let admission = AdmissionRef::decode(r).map_err(dm)?;
    let ops = CapOps(r.u32().map_err(dm)?);
    check_ops(CapKind::BucketAdmin, ops)?;
    // a bucket operation carries no SEAM-05 io fields
    if r.u8().map_err(dm)? != 0 {
        return Err(invalid());
    }
    // SEAM-02 INV-DM-10: an extension entry this version cannot carry is refused, never skipped
    ExtensionContext::decode(r).map_err(dm)?;
    Ok(BucketBodyClaim {
        binding,
        principal,
        guard_digest,
        admission,
        ops,
    })
}

/// The bucket request the holder is about to execute (step 5).
#[derive(Debug)]
pub struct BucketRequestFacts<'a> {
    /// The envelope's tenant and namespace.
    pub scope: &'a NamespaceScope,
    /// The bucket the request names.
    pub target: &'a BucketAdminTarget,
    /// The operation.
    pub operation: OperationCode,
}

/// Steps 6 and 7 for a `BucketAdmin` token (as [`CurrencyCheck`]); an error is a failed read and refuses.
pub trait BucketCurrencyCheck {
    /// Admission, policy generation and guard digest are current.
    ///
    /// # Errors
    /// A failed read of current authority.
    fn is_current(&self, header: &CapHeader, body: &BucketBodyClaim) -> Result<bool, AuthError>;
    /// The token is on the session's revocation list.
    ///
    /// # Errors
    /// A failed read of the revocation list.
    fn is_revoked(&self, id: &ScopedCapabilityId) -> Result<bool, AuthError>;
}

/// A `BucketAdmin` token that passed every step. Built only by [`verify_bucket_admin`]; not `Clone`.
#[derive(Debug)]
pub struct VerifiedBucketAdmin {
    header: CapHeader,
    body: BucketBodyClaim,
}

impl VerifiedBucketAdmin {
    /// The verified header.
    pub fn header(&self) -> &CapHeader {
        &self.header
    }

    /// The verified body.
    pub fn body(&self) -> &BucketBodyClaim {
        &self.body
    }
}

/// SEAM-14 §3.15 verification of a `BucketAdmin` (kind 13) token at the holder, steps 1-7 in the object kinds' order;
/// the first failure refuses with no partial result. Step 5: the token's scope, target and operation equal the
/// request's, and its ops are `BUCKET_ADMIN`. Any other kind is refused at step 1.
///
/// # Errors
/// Step 1, 2, 3a, 4, 5, 7: `AUZ_CAPABILITY_INVALID` (3a with `security_event`); step 3b, 6: `AUZ_STALE_GENERATION`;
/// a failed read in step 6 or 7 refuses with that error.
pub fn verify_bucket_admin(
    token: &[u8],
    holder: &HolderContext<'_>,
    request: &BucketRequestFacts<'_>,
    currency: &dyn BucketCurrencyCheck,
    seen: &mut SeenTable,
) -> Result<VerifiedBucketAdmin, Refusal> {
    // step 1: bounded decode, before any parsing
    if token.len() > MAX_TOKEN_LEN || token.len() < TAG_LEN {
        return Err(invalid().into());
    }
    let mut r = Reader::new(token);
    let header = decode_header(&mut r)?;
    if header.kind != CapKind::BucketAdmin {
        return Err(invalid().into());
    }
    let header_end = token.len() - r.remaining();
    let body = decode_bucket_body(&mut r)?;
    let body_end = token.len() - r.remaining();
    let tag = r.take(TAG_LEN).map_err(dm)?;
    r.finish().map_err(dm)?;
    // steps 2-4
    session_steps(
        token,
        header_end,
        body_end,
        tag,
        &header,
        holder,
        Some(seen),
    )?;
    // step 5: the request is exactly the token's
    let claim = &body.binding;
    if claim.scope != *request.scope
        || claim.target != *request.target
        || claim.operation != request.operation
        || body.ops != CapOps::BUCKET_ADMIN
    {
        return Err(invalid().into());
    }
    // step 6: admission, policy and guard digest current; a failed read refuses
    if !currency.is_current(&header, &body)? {
        return Err(AuthError::StaleGeneration.into());
    }
    // step 7: not revoked; a failed read refuses
    if currency.is_revoked(&header.capability_id)? {
        return Err(invalid().into());
    }
    Ok(VerifiedBucketAdmin { header, body })
}

// ---------------------------------------------------------------------------------------------------------------
// Kind 15, WriterLock (S4.6 writer locks; SEAM-14 owner's OK of 9 November 2026): the token that lets one storage
// worker acquire, heartbeat, release, reconcile or break the writer lock of one exact key (SEAM-06 §3.13; reconcile
// and break since slice 3). The header, the MAC, the holder, the lifetime and the revocation steps are the object
// kinds' own; the binding names the lock identity (SEAM-06 INV-LK-01: bucket ID and exact key bytes) and, for
// heartbeat, release and reconcile, the SHA-256 fingerprint of the lock token the client presented
// (`nv_stx_locks::token::lock_token_fp`, the only function that computes it), so a capability minted for one token is
// useless with another; a break binds the client's expected fencing counter instead. The lb never holds the
// lock-token ring (SEAM-06 INV-LK-15) and so cannot bind the lock's current counter or session; storage opens the
// token, and compares a break's counter with the record, in its transaction.
// ---------------------------------------------------------------------------------------------------------------

/// DM-CBE struct code of `WriterLockBinding v1` (SEAM-14 block; row owed in the docs PR).
pub const WRITER_LOCK_BINDING_CODE: u16 = 0x1404;
/// Schema version of `WriterLockBinding`.
pub const WRITER_LOCK_BINDING_VERSION: u16 = 1;
/// SEAM-07 §3.9 operation code of `WriterLockAcquire`.
pub const OP_WRITER_LOCK_ACQUIRE: u16 = 58;
/// SEAM-07 §3.9 operation code of `WriterLockHeartbeat`.
pub const OP_WRITER_LOCK_HEARTBEAT: u16 = 59;
/// SEAM-07 §3.9 operation code of `WriterLockRelease`.
pub const OP_WRITER_LOCK_RELEASE: u16 = 60;
/// (S4.6 slice 3, pilot allocation) SEAM-07 §3.9 operation code of `WriterLockReconcile`: the owner reactivates an
/// orphaned lock presenting its old token, so the binding carries that token's fingerprint.
pub const OP_WRITER_LOCK_RECONCILE: u16 = 61;
/// (S4.6 slice 3) SEAM-07 §3.9 operation code of `WriterLockBreak`: an administrative break, no token; the binding
/// carries the `expected_fencing_counter` instead (the SEAM-14 owner's ruling of 9 November 2026).
pub const OP_WRITER_LOCK_BREAK: u16 = 62;
/// S3 keys are at most 1,024 bytes (SEAM-07 INV-S3-10); a binding never carries more.
pub const MAX_LOCK_KEY_LEN: usize = 1024;

/// What a `WriterLock` token binds (struct `0x1404` v1, the first field of its `CapBody`): the namespace, the bucket,
/// the exact key bytes, the operation (58-62), the presented token's fingerprint (heartbeat, release and reconcile
/// only), the break's expected fencing counter (break only), the worker and the policy generation. Decoded at the
/// holder as a claim and compared field by field with the request ([`verify_writer_lock`] step 5); it authorizes
/// nothing by itself.
#[derive(Clone, PartialEq, Eq)]
pub struct WriterLockBinding {
    /// Tenant and namespace.
    pub scope: NamespaceScope,
    /// The bucket (its immutable ID, never the name: SEAM-06 INV-LK-01).
    pub bucket: BucketId,
    /// The exact key bytes, 1..=1,024, never normalized.
    pub key: Vec<u8>,
    /// The operation: 58 acquire, 59 heartbeat, 60 release, 61 reconcile, 62 break.
    pub operation: OperationCode,
    /// `lock_token_fp` of the presented lock token: `None` for acquire and break, `Some` for heartbeat, release and
    /// reconcile (the SEAM-14 owner's condition (b); any other pairing is malformed at mint and at decode).
    pub token_fp: Option<[u8; 32]>,
    /// The break's `expected_fencing_counter`, >= 1: `Some` exactly for break (62), `None` for every other operation
    /// (the SEAM-14 owner's ruling of 9 November 2026), so a break capability never acts on another incarnation of
    /// the lock.
    pub expected_fencing_counter: Option<u64>,
    /// The worker the token is for.
    pub worker: ServiceInstanceRef,
    /// The namespace policy generation of the decision.
    pub policy: PolicyGeneration,
}

impl core::fmt::Debug for WriterLockBinding {
    /// The key is tenant data: only its length shows (MVP §16 L1089).
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WriterLockBinding")
            .field("scope", &self.scope)
            .field("bucket", &self.bucket)
            .field("key_len", &self.key.len())
            .field("operation", &self.operation)
            .field("token_fp", &self.token_fp.is_some())
            .field("expected_fencing_counter", &self.expected_fencing_counter)
            .field("worker", &self.worker)
            .field("policy", &self.policy)
            .finish()
    }
}

fn writer_lock_binding_code() -> Result<StructCode, AuthError> {
    StructCode::new(WRITER_LOCK_BINDING_CODE).map_err(|_| invalid())
}

/// SEAM-14 owner's condition (b): the fingerprint's presence follows the operation, and an operation outside 58-62 is
/// never a lock operation; the owner's ruling of 9 November 2026: the expected fencing counter is present (>= 1)
/// exactly for break.
fn check_lock_shape(
    operation: OperationCode,
    key: &[u8],
    fp: Option<&[u8; 32]>,
    expected: Option<u64>,
) -> Result<(), AuthError> {
    if key.is_empty() || key.len() > MAX_LOCK_KEY_LEN {
        return Err(invalid());
    }
    match (operation.0, fp, expected) {
        (OP_WRITER_LOCK_ACQUIRE, None, None)
        | (
            OP_WRITER_LOCK_HEARTBEAT | OP_WRITER_LOCK_RELEASE | OP_WRITER_LOCK_RECONCILE,
            Some(_),
            None,
        ) => Ok(()),
        (OP_WRITER_LOCK_BREAK, None, Some(c)) if c >= 1 => Ok(()),
        _ => Err(invalid()),
    }
}

impl WriterLockBinding {
    #[cfg(feature = "mint")]
    fn encode(&self, w: &mut Writer) -> Result<(), AuthError> {
        check_lock_shape(
            self.operation,
            &self.key,
            self.token_fp.as_ref(),
            self.expected_fencing_counter,
        )?;
        w.struct_header(writer_lock_binding_code()?, WRITER_LOCK_BINDING_VERSION);
        self.scope.encode(w);
        self.bucket.encode(w);
        w.bytes16(&self.key).map_err(|_| invalid())?;
        self.operation.encode(w);
        match &self.token_fp {
            None => w.u8(0),
            Some(fp) => {
                w.u8(1);
                w.raw(fp);
            }
        }
        match self.expected_fencing_counter {
            None => w.u8(0),
            Some(c) => {
                w.u8(1);
                w.u64(c);
            }
        }
        self.worker.encode(w);
        self.policy.encode(w);
        Ok(())
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, AuthError> {
        if r.struct_header(writer_lock_binding_code()?).map_err(dm)? != WRITER_LOCK_BINDING_VERSION
        {
            return Err(invalid());
        }
        let scope = NamespaceScope::decode(r).map_err(dm)?;
        let bucket = BucketId::decode(r).map_err(dm)?;
        let key = r.bytes16().map_err(dm)?.to_vec();
        let operation = OperationCode::decode(r).map_err(dm)?;
        let token_fp = match r.u8().map_err(dm)? {
            0 => None,
            1 => Some(r.array::<32>().map_err(dm)?),
            _ => return Err(invalid()),
        };
        let expected_fencing_counter = match r.u8().map_err(dm)? {
            0 => None,
            1 => Some(r.u64().map_err(dm)?),
            _ => return Err(invalid()),
        };
        check_lock_shape(operation, &key, token_fp.as_ref(), expected_fencing_counter)?;
        Ok(Self {
            scope,
            bucket,
            key,
            operation,
            token_fp,
            expected_fencing_counter,
            worker: ServiceInstanceRef::decode(r).map_err(dm)?,
            policy: PolicyGeneration::decode(r).map_err(dm)?,
        })
    }
}

/// What the issuing kernel puts in a `WriterLock` token. The binding's fields come from the kernel-minted context
/// (and, for heartbeat, release and reconcile, the fingerprint of the client's token; for break, its expected fencing
/// counter); only the kernel enables `mint`.
#[cfg(feature = "mint")]
#[derive(Debug)]
pub struct WriterLockMintRequest<'a> {
    /// Fresh CSPRNG ID, minted by the kernel.
    pub capability_id: ScopedCapabilityId,
    /// The issuing kernel's instance.
    pub issuer: InstanceRef,
    /// The holder.
    pub holder: HolderBinding,
    /// Issuer trusted time, or 0 when untrusted (OD-AUZ-05).
    pub issued_at_ms: u64,
    /// Lifetime, 1..=300,000 ms.
    pub ttl_ms: u32,
    /// What the token binds.
    pub binding: &'a WriterLockBinding,
    /// The validated principal.
    pub principal: PrincipalId,
    /// [`guard_digest`] of the decision's guard set.
    pub guard_digest: [u8; 16],
    /// The holder's current admission.
    pub admission: AdmissionRef,
}

/// Builds a `WriterLock` (kind 15) token under `key`: ops exactly `LOCK`, no `io`, not renewable.
///
/// # Errors
/// `AUZ_CAPABILITY_INVALID` for a field out of its bounds (ttl, an all-zero device digest, a key of 0 or more than
/// 1,024 bytes, an operation outside 58-62, a fingerprint present on acquire or break or absent on heartbeat, release or
/// reconcile, an expected counter absent or 0 on break or present on any other operation) or a token above 4,096 bytes.
// SEAM-14 INV-AUZ-34: only the kernel mints (feature `mint`, SEAM-01 [mint] "*/mint")
#[cfg(feature = "mint")]
pub fn mint_writer_lock(
    req: &WriterLockMintRequest<'_>,
    key: &SessionCapKey,
) -> Result<Vec<u8>, AuthError> {
    if req.ttl_ms == 0 || req.ttl_ms > MAX_TTL_MS {
        return Err(invalid());
    }
    let header = encode_header(
        CapKind::WriterLock,
        false,
        &req.capability_id,
        &req.issuer,
        &req.holder,
        key,
        req.issued_at_ms,
        req.ttl_ms,
        CapOps::LOCK,
    )?;
    let mut b = Writer::new();
    b.struct_header(body_code()?, 1);
    req.binding.encode(&mut b)?;
    req.principal.encode(&mut b);
    b.raw(&req.guard_digest);
    req.admission.encode(&mut b);
    b.u32(CapOps::LOCK.0);
    b.u8(0);
    ExtensionContext::empty().encode(&mut b);
    let body = b.into_bytes();
    let tag = key.tag(&header, &body);
    let mut out = Vec::with_capacity(header.len() + body.len() + TAG_LEN);
    out.extend_from_slice(&header);
    out.extend_from_slice(&body);
    out.extend_from_slice(tag.as_ref());
    // SEAM-14 INV-AUZ-31: the issuer never sends what the holder refuses (step 1 bound)
    if out.len() > MAX_TOKEN_LEN {
        return Err(invalid());
    }
    Ok(out)
}

/// A decoded `WriterLock` body (step 1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WriterLockBodyClaim {
    /// The binding as claimed by the token.
    pub binding: WriterLockBinding,
    /// Principal.
    pub principal: PrincipalId,
    /// Guard set digest.
    pub guard_digest: [u8; 16],
    /// Holder admission.
    pub admission: AdmissionRef,
    /// Ops (exactly `LOCK`).
    pub ops: CapOps,
}

fn decode_writer_lock_body(r: &mut Reader<'_>) -> Result<WriterLockBodyClaim, AuthError> {
    if r.struct_header(body_code()?).map_err(dm)? != 1 {
        return Err(invalid());
    }
    let binding = WriterLockBinding::decode(r)?;
    let principal = PrincipalId::decode(r).map_err(dm)?;
    let guard_digest = r.array::<16>().map_err(dm)?;
    let admission = AdmissionRef::decode(r).map_err(dm)?;
    let ops = CapOps(r.u32().map_err(dm)?);
    check_ops(CapKind::WriterLock, ops)?;
    // a lock operation carries no SEAM-05 io fields
    if r.u8().map_err(dm)? != 0 {
        return Err(invalid());
    }
    // SEAM-02 INV-DM-10: an extension entry this version cannot carry is refused, never skipped
    ExtensionContext::decode(r).map_err(dm)?;
    Ok(WriterLockBodyClaim {
        binding,
        principal,
        guard_digest,
        admission,
        ops,
    })
}

/// The lock request the holder is about to execute (step 5).
#[derive(Debug)]
pub struct WriterLockRequestFacts<'a> {
    /// The envelope's tenant and namespace.
    pub scope: &'a NamespaceScope,
    /// The bucket the request names.
    pub bucket: &'a BucketId,
    /// The exact key bytes the request names.
    pub key: &'a [u8],
    /// The operation.
    pub operation: OperationCode,
    /// `lock_token_fp` over the token bytes the request carries (heartbeat, release and reconcile), computed by the
    /// holder with `nv_stx_locks::token::lock_token_fp` BEFORE anything opens the token (the SEAM-14 owner's condition
    /// (c)).
    pub token_fp: Option<&'a [u8; 32]>,
    /// The break's expected fencing counter as the request carries it (SEAM-08 `WriterLockTarget.expected_counter`);
    /// `None` for every other operation.
    pub expected_fencing_counter: Option<u64>,
}

/// Steps 6 and 7 for a `WriterLock` token (as [`CurrencyCheck`]); an error is a failed read and refuses.
pub trait WriterLockCurrencyCheck {
    /// Admission, policy generation and guard digest are current.
    ///
    /// # Errors
    /// A failed read of current authority.
    fn is_current(&self, header: &CapHeader, body: &WriterLockBodyClaim)
    -> Result<bool, AuthError>;
    /// The token is on the session's revocation list.
    ///
    /// # Errors
    /// A failed read of the revocation list.
    fn is_revoked(&self, id: &ScopedCapabilityId) -> Result<bool, AuthError>;
}

/// A `WriterLock` token that passed every step. Built only by [`verify_writer_lock`]; not `Clone`.
#[derive(Debug)]
pub struct VerifiedWriterLock {
    header: CapHeader,
    body: WriterLockBodyClaim,
}

impl VerifiedWriterLock {
    /// The verified header.
    pub fn header(&self) -> &CapHeader {
        &self.header
    }

    /// The verified body.
    pub fn body(&self) -> &WriterLockBodyClaim {
        &self.body
    }
}

/// SEAM-14 §3.15 verification of a `WriterLock` (kind 15) token at the holder, steps 1-7 in the object kinds' order;
/// the first failure refuses with no partial result. Step 5: the token's scope, bucket, key, operation, token
/// fingerprint and expected fencing counter equal the request's, and its ops are exactly `LOCK`. Any other kind (14
/// included) is refused at step 1.
///
/// # Errors
/// Step 1, 2, 3a, 4, 5, 7: `AUZ_CAPABILITY_INVALID` (3a with `security_event`); step 3b, 6: `AUZ_STALE_GENERATION`;
/// a failed read in step 6 or 7 refuses with that error.
pub fn verify_writer_lock(
    token: &[u8],
    holder: &HolderContext<'_>,
    request: &WriterLockRequestFacts<'_>,
    currency: &dyn WriterLockCurrencyCheck,
    seen: &mut SeenTable,
) -> Result<VerifiedWriterLock, Refusal> {
    // step 1: bounded decode, before any parsing
    if token.len() > MAX_TOKEN_LEN || token.len() < TAG_LEN {
        return Err(invalid().into());
    }
    let mut r = Reader::new(token);
    let header = decode_header(&mut r)?;
    if header.kind != CapKind::WriterLock {
        return Err(invalid().into());
    }
    let header_end = token.len() - r.remaining();
    let body = decode_writer_lock_body(&mut r)?;
    let body_end = token.len() - r.remaining();
    let tag = r.take(TAG_LEN).map_err(dm)?;
    r.finish().map_err(dm)?;
    // steps 2-4
    session_steps(
        token,
        header_end,
        body_end,
        tag,
        &header,
        holder,
        Some(seen),
    )?;
    // step 5: the request is exactly the token's; the fingerprint comparison is what keeps a capability minted for
    // one lock token from carrying another, and the expected counter one minted for one incarnation of a lock from
    // breaking another
    let claim = &body.binding;
    if claim.scope != *request.scope
        || claim.bucket != *request.bucket
        || claim.key.as_slice() != request.key
        || claim.operation != request.operation
        || claim.token_fp.as_ref() != request.token_fp
        || claim.expected_fencing_counter != request.expected_fencing_counter
        || body.ops != CapOps::LOCK
    {
        return Err(invalid().into());
    }
    // step 6: admission, policy and guard digest current; a failed read refuses
    if !currency.is_current(&header, &body)? {
        return Err(AuthError::StaleGeneration.into());
    }
    // step 7: not revoked; a failed read refuses
    if currency.is_revoked(&header.capability_id)? {
        return Err(invalid().into());
    }
    Ok(VerifiedWriterLock { header, body })
}

// Kind 6, ReplicaWrite (S4.32 slice S2): the peer-stage token, in its own module.
mod replica_write;
pub use replica_write::*;

// Kind 7, PeerFetch (S4.32 slice S2f): the peer-fetch token, in its own module.
mod peer_fetch;
pub use peer_fetch::*;

/// SEAM-14 0.25 (D36 D9-3b): the head's `StagePass` (unit tests, because the seed is private). The tokens are the
/// independent reference's (`tools/fixture-ref/capability_token_ref.py`, CT-AUZ-62's vectors in nv-stx-kernel), so no
/// test here mints; the re-run's DENY and PRESERVE halves are CT-AUZ-62's, in nv-stx-kernel.
#[cfg(test)]
mod stage_pass {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )]

    use super::*;
    use nv_stx_types::generation::{ExecutionGeneration, InstanceGeneration};
    use nv_stx_types::id::{IdKind, TypedId};
    use nv_stx_types::name::ObjectKey;
    use nv_stx_types::scope::{BucketScope, NamespaceScope};

    const VECTORS: &str = include_str!("../../nv-stx-kernel/tests/vectors/capability-token-v1.txt");

    fn v(name: &str) -> Vec<u8> {
        let hex = VECTORS
            .lines()
            .find_map(|l| l.strip_prefix(&format!("{name}=")))
            .unwrap_or_else(|| panic!("no vector {name}"));
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    fn tid<K: IdKind>(n: u8) -> TypedId<K> {
        let mut b = [0u8; 16];
        b[15] = n;
        TypedId::from_bytes(b).unwrap()
    }

    struct Current;
    impl CurrencyCheck for Current {
        fn is_current(&self, _: &CapHeader, _: &CapBodyClaim) -> Result<bool, AuthError> {
            Ok(true)
        }
        fn is_revoked(&self, _: &ScopedCapabilityId) -> Result<bool, AuthError> {
            Ok(false)
        }
    }

    /// The reference fixture: namespace 2, bucket 3, "photos/cat.jpg", generation 4, holder 40 at generation 3.
    fn head(token: &str, op: u16, ops: CapOps) -> Result<VerifiedCapability, Refusal> {
        let key = SessionCapKey::new(77, [0x5A; 32]);
        let object = ObjectIdentity {
            bucket: BucketScope {
                ns: NamespaceScope {
                    tenant: tid(1),
                    namespace: tid(2),
                },
                bucket: tid(3),
            },
            key: ObjectKey::from_wire_bytes(b"photos/cat.jpg").unwrap(),
        };
        verify(
            &v(token),
            &HolderContext {
                key: &key,
                instance: InstanceRef {
                    id: tid(40),
                    generation: InstanceGeneration::new(3).unwrap(),
                },
                device_context_digest: device_context_digest(&tid(5), &tid(6), &[7u8; 32]),
                now_ns: 1_000,
                trusted_now_ms: None,
            },
            &RequestFacts {
                object: &object,
                generation: BoundGeneration::Resolved(tid(4)),
                range: ByteRange::new(0, 512).unwrap(),
                operation: OperationCode(op),
                ops,
            },
            &Current,
            &mut SeenTable::new(4),
        )
    }

    fn exec(n: u64) -> ExecutionGeneration {
        ExecutionGeneration::new(n).unwrap()
    }

    /// PRESERVE: the head verify of a `STAGE` request records one pass; taking it binds the drawn execution and the
    /// token's identity and session key. DENY: a second take is `None` (the pass moves out exactly once).
    #[test]
    fn a_stage_head_records_one_pass_taken_once() {
        let mut cap = head("token-put-stage", 20, CapOps::STAGE).unwrap();
        let pass = cap
            .take_stage_pass(exec(7))
            .expect("a STAGE head records a pass");
        assert_eq!(
            (
                pass.capability_id,
                pass.session_key_id,
                pass.execution.get()
            ),
            (cap.header().capability_id, 77, 7)
        );
        assert!(cap.take_stage_pass(exec(7)).is_none(), "taken once");
        assert!(
            cap.take_stage_pass(exec(8)).is_none(),
            "nor for another execution"
        );
    }

    /// DENY: a head that is not a `STAGE` request records no pass: a `READ` (GET) head, and a `PUBLISH`-only head of a
    /// PUT token (only the staging head proves a first sight the re-run may rely on).
    #[test]
    fn no_pass_without_a_stage_head() {
        let mut get = head("token-get-read", 21, CapOps::READ).unwrap();
        assert!(get.take_stage_pass(exec(1)).is_none());
        let mut publish_only = head("token-put-stage", 20, CapOps::PUBLISH).unwrap();
        assert!(publish_only.take_stage_pass(exec(1)).is_none());
    }

    /// One publication attempt's re-run of the reference PUT token with `pass` borrowed, `revoked` saying whether the
    /// session's step 7 list holds the token.
    fn attempt(pass: &StagePass, revoked: bool) -> Result<VerifiedCapability, Refusal> {
        struct Live(bool);
        impl CurrencyCheck for Live {
            fn is_current(&self, _: &CapHeader, _: &CapBodyClaim) -> Result<bool, AuthError> {
                Ok(true)
            }
            fn is_revoked(&self, _: &ScopedCapabilityId) -> Result<bool, AuthError> {
                Ok(self.0)
            }
        }
        let key = SessionCapKey::new(77, [0x5A; 32]);
        let object = ObjectIdentity {
            bucket: BucketScope {
                ns: NamespaceScope {
                    tenant: tid(1),
                    namespace: tid(2),
                },
                bucket: tid(3),
            },
            key: ObjectKey::from_wire_bytes(b"photos/cat.jpg").unwrap(),
        };
        reverify_publish_attempt(
            &v("token-put-stage"),
            pass,
            exec(7),
            &HolderContext {
                key: &key,
                instance: InstanceRef {
                    id: tid(40),
                    generation: InstanceGeneration::new(3).unwrap(),
                },
                device_context_digest: device_context_digest(&tid(5), &tid(6), &[7u8; 32]),
                now_ns: 2_000,
                trusted_now_ms: None,
            },
            &RequestFacts {
                object: &object,
                generation: BoundGeneration::Resolved(tid(4)),
                range: ByteRange::new(0, 512).unwrap(),
                operation: OperationCode(20),
                ops: CapOps::PUBLISH,
            },
            &Live(revoked),
        )
    }

    /// SEAM-14 owner ruling (i) (nv-stx7, 7 November 2026), the D36 permit-view fold. ALLOW: the re-run repeats on a
    /// conflict attempt with the same borrowed pass (a conflict never consumes it, and the retry is not a replay: no
    /// first-seen table). DENY: a revocation between attempts refuses the retry's re-run.
    #[test]
    fn the_borrowed_pass_reruns_per_attempt_and_a_revoke_between_attempts_refuses() {
        let mut cap = head("token-put-stage", 20, CapOps::STAGE).unwrap();
        let pass = cap.take_stage_pass(exec(7)).unwrap();
        assert!(attempt(&pass, false).is_ok(), "the first attempt");
        assert!(attempt(&pass, false).is_ok(), "a plain retry");
        let r = attempt(&pass, true).expect_err("revoked before the retry");
        assert_eq!(r.error.code(), Some("AUZ_CAPABILITY_INVALID"));
        assert!(!r.security_event, "a revoke is no security event");
    }
}

/// SEAM-14 CT-AUZ-63 (0.13): the §3.15.1 session capability key. Unit tests, because the key bytes are private: the
/// oracle is the independent `tools/fixture-ref/session_cap_key_ref.py` (RFC 7748 §6.1 X25519 keys, HKDF written from
/// RFC 5869), whose vectors are `tests/vectors/session-cap-key-v1.txt`.
#[cfg(test)]
mod ct_auz_63 {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )]

    use super::*;

    const VECTORS: &str = include_str!("../tests/vectors/session-cap-key-v1.txt");

    fn v(name: &str) -> Vec<u8> {
        let hex = VECTORS
            .lines()
            .find_map(|l| l.strip_prefix(&format!("{name}=")))
            .unwrap_or_else(|| panic!("no vector {name}"));
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    fn alice() -> CapKeyShare {
        CapKeyShare::from_private_bytes(&v("alice-private")).unwrap()
    }

    fn bob() -> CapKeyShare {
        CapKeyShare::from_private_bytes(&v("bob-private")).unwrap()
    }

    fn nonce(name: &str) -> [u8; SESSION_NONCE_LEN] {
        v(name).try_into().unwrap()
    }

    fn derive(
        share: CapKeyShare,
        peer: &[u8],
        a: &[u8; SESSION_NONCE_LEN],
        b: &[u8; SESSION_NONCE_LEN],
        id: u32,
    ) -> SessionCapKey {
        SessionCapKey::derive_uds(share, peer, a, b, id).unwrap()
    }

    /// PRESERVE: the RFC 7748 public shares; both ends derive the reference key for `cap_key_id` 77.
    #[test]
    fn both_ends_derive_the_reference_key() {
        assert_eq!(alice().public_share().to_vec(), v("alice-public"));
        assert_eq!(bob().public_share().to_vec(), v("bob-public"));
        let (n1, n2) = (nonce("initiator-nonce"), nonce("acceptor-nonce"));
        let initiator = derive(alice(), &v("bob-public"), &n1, &n2, 77);
        let acceptor = derive(bob(), &v("alice-public"), &n1, &n2, 77);
        assert_eq!(initiator.key.to_vec(), v("session-key-77"));
        assert_eq!(*initiator.key, *acceptor.key);
        assert_eq!((initiator.key_id(), acceptor.key_id()), (77, 77));
    }

    /// DENY: another `cap_key_id`, swapped nonces or another session's share give a different key; a wrong-length or
    /// small-order (all-zero) share is refused. A nonce of another length cannot be passed at all (`[u8; 32]`).
    #[test]
    fn every_input_changes_or_refuses_the_key() {
        let (n1, n2) = (nonce("initiator-nonce"), nonce("acceptor-nonce"));
        let base = derive(alice(), &v("bob-public"), &n1, &n2, 77);
        let other_id = derive(alice(), &v("bob-public"), &n1, &n2, 78);
        assert_eq!(other_id.key.to_vec(), v("session-key-78"));
        assert_ne!(*other_id.key, *base.key);
        let swapped = derive(alice(), &v("bob-public"), &n2, &n1, 77);
        assert_eq!(swapped.key.to_vec(), v("session-key-77-swapped-nonces"));
        assert_ne!(*swapped.key, *base.key);
        let stranger = CapKeyShare::generate().unwrap().public_share();
        assert_ne!(*derive(alice(), &stranger, &n1, &n2, 77).key, *base.key);
        let refuse =
            |peer: &[u8]| SessionCapKey::derive_uds(alice(), peer, &n1, &n2, 77).unwrap_err();
        assert_eq!(refuse(&v("bob-public")[..31]), AuthError::CapabilityInvalid);
        assert_eq!(refuse(&[0u8; 33]), AuthError::CapabilityInvalid);
        assert_eq!(
            refuse(&[0u8; 32]),
            AuthError::CapabilityInvalid,
            "small-order point"
        );
    }

    /// PRESERVE: two fresh shares agree; DENY: two different sessions never share a key.
    #[test]
    fn fresh_shares_agree_and_sessions_differ() {
        let (n1, n2) = (&[1u8; SESSION_NONCE_LEN], &[2u8; SESSION_NONCE_LEN]);
        let (a, b) = (
            CapKeyShare::generate().unwrap(),
            CapKeyShare::generate().unwrap(),
        );
        let (pa, pb) = (a.public_share(), b.public_share());
        let ka = derive(a, &pb, n1, n2, 1);
        let kb = derive(b, &pa, n1, n2, 1);
        assert_eq!(*ka.key, *kb.key);
        let (c, d) = (
            CapKeyShare::generate().unwrap(),
            CapKeyShare::generate().unwrap(),
        );
        let pd = d.public_share();
        assert_ne!(*derive(c, &pd, n1, n2, 1).key, *ka.key);
    }

    /// The exporter path is a pass-through of the 32 exported bytes; the label and context are the seam's.
    #[test]
    fn the_tls_exporter_path_and_constants() {
        let k = SessionCapKey::from_tls_exporter([9u8; 32], 5);
        assert_eq!((*k.key, k.key_id()), ([9u8; 32], 5));
        assert_eq!(TLS_EXPORTER_LABEL, b"EXPORTER-nv-stx-capability-v1");
        let ctx = tls_exporter_context(&[1u8; SESSION_NONCE_LEN], &[2u8; SESSION_NONCE_LEN]);
        assert_eq!((&ctx[..32], &ctx[32..]), (&[1u8; 32][..], &[2u8; 32][..]));
    }

    /// SEAM-14 INV-AUZ-42: diagnostics show no key material.
    #[test]
    fn debug_shows_no_key() {
        let shown = format!(
            "{:?} {:?}",
            alice(),
            SessionCapKey::from_tls_exporter([0xA5; 32], 5)
        );
        assert!(
            !shown.to_lowercase().contains("a5") && !shown.contains("77076d"),
            "{shown}"
        );
    }
}

#[cfg(test)]
mod seen_table {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )]

    use super::*;

    const S: u64 = 1_000_000_000;

    fn id(n: u64) -> ScopedCapabilityId {
        let mut b = [0u8; 16];
        b[8..].copy_from_slice(&(n + 1).to_be_bytes());
        ScopedCapabilityId::from_bytes(b).unwrap()
    }

    /// SEAM-14 INV-AUZ-32, DENY: a full table of live entries refuses a new token and evicts nothing; each held token
    /// still answers its own first sight.
    #[test]
    fn a_full_table_of_live_entries_never_admits() {
        let mut t = SeenTable::new(3);
        for n in 0..3 {
            assert_eq!(t.first_seen(&id(n), n * S, 5_000), Ok(n * S));
        }
        assert_eq!(
            t.first_seen(&id(9), 4 * S, 5_000),
            Err(AuthError::CapabilityInvalid)
        );
        for n in 0..3 {
            assert_eq!(t.first_seen(&id(n), 4 * S, 5_000), Ok(n * S));
        }
        assert_eq!(t.len(), 3);
    }

    /// DENY: with room in the table nothing is reclaimed, so a token re-presented past its TTL keeps its first sight
    /// and step 4 refuses it (`now - first > ttl`); pruning only when full never restarts a held token's lifetime.
    #[test]
    fn deny_a_token_re_presented_past_its_ttl_keeps_its_first_sight() {
        let mut t = SeenTable::new(8);
        assert_eq!(t.first_seen(&id(1), 0, 5_000), Ok(0));
        assert_eq!(t.first_seen(&id(2), 6 * S, 5_000), Ok(6 * S));
        assert_eq!(t.first_seen(&id(1), 6 * S, 5_000), Ok(0));
        // a full table reclaims only expired entries, then admits
        let mut t = SeenTable::new(2);
        assert_eq!(t.first_seen(&id(1), 0, 5_000), Ok(0));
        assert_eq!(t.first_seen(&id(2), S, 5_000), Ok(S));
        assert_eq!(t.first_seen(&id(3), 11 * S / 2, 5_000), Ok(11 * S / 2));
        assert_eq!(
            t.len(),
            2,
            "at 5.5 s id 1 (expired at 5 s) is reclaimed, id 2 (live to 6 s) kept"
        );
        assert_eq!(t.first_seen(&id(2), 11 * S / 2, 5_000), Ok(S));
    }

    /// ALLOW: the b1 ceiling (7 November 2026): 2,048 entries at a 30 s TTL refused new tokens past ~68/s per session.
    /// At the lb's 5 s object TTL and storage's 16,384 entries, 3,200 new tokens/s for 60 s are every one admitted.
    #[test]
    fn allow_a_sustained_new_token_rate_past_the_old_ceiling() {
        let mut t = SeenTable::new(16_384);
        let step = S / 3_200;
        for n in 0..192_000u64 {
            assert!(
                t.first_seen(&id(n), n * step, 5_000).is_ok(),
                "token {n} refused"
            );
        }
        // the old sizing refuses well inside the same stream
        let mut old = SeenTable::new(2_048);
        let refused = (0..192_000u64)
            .filter(|n| old.first_seen(&id(*n), n * step, 30_000).is_err())
            .count();
        assert!(refused > 0, "the old ceiling is real");
    }
}

/// S4.6 tagging slice 2 (the SEAM-14 owner's condition 1): an `ObjectMetadata` (14) token carries exactly `TAG`, and
/// `TAG` rides on no other kind.
#[cfg(test)]
mod object_metadata_kind {
    use super::*;

    #[test]
    fn kind_14_carries_exactly_tag_and_tag_no_other_kind() {
        // ALLOW: the kind decodes from its code and carries TAG
        assert_eq!(CapKind::from_code(14), Some(CapKind::ObjectMetadata));
        assert!(check_ops(CapKind::ObjectMetadata, CapOps::TAG).is_ok());
        // DENY: any other op on kind 14, alone or with TAG; no ops at all
        for ops in [
            CapOps::READ,
            CapOps::DELETE,
            CapOps::TAG.with(CapOps::READ),
            CapOps::TAG.with(CapOps::PUBLISH),
            CapOps(0),
        ] {
            assert!(check_ops(CapKind::ObjectMetadata, ops).is_err(), "{ops:?}");
        }
        // DENY: TAG on every other token kind
        for kind in [
            CapKind::ObjectRead,
            CapKind::ObjectStage,
            CapKind::ObjectPublish,
            CapKind::MetadataRead,
            CapKind::ObjectDelete,
            CapKind::BucketAdmin,
        ] {
            assert!(check_ops(kind, CapOps::TAG).is_err(), "{kind:?}");
        }
        // DENY: LOCK (bit 10) is kind 15's alone, and the bit above RETENTION_BYPASS (13) is unknown
        assert!(check_ops(CapKind::ObjectMetadata, CapOps::LOCK).is_err());
        assert!(check_ops(CapKind::ObjectMetadata, CapOps(1 << 14)).is_err());
    }

    /// S4.6 Object Lock slice 2: ALLOW a kind 14 token of exactly `RETENTION` or `RETENTION | RETENTION_BYPASS`;
    /// DENY the bypass bit alone or beside a tag or hold write, retention beside any other op, and both bits on every
    /// other kind.
    #[test]
    fn kind_14_carries_retention_and_the_bypass_only_beside_it() {
        assert!(check_ops(CapKind::ObjectMetadata, CapOps::RETENTION).is_ok());
        assert!(
            check_ops(
                CapKind::ObjectMetadata,
                CapOps::RETENTION.with(CapOps::RETENTION_BYPASS)
            )
            .is_ok()
        );
        for ops in [
            CapOps::RETENTION_BYPASS,
            CapOps::TAG.with(CapOps::RETENTION_BYPASS),
            CapOps::LEGAL_HOLD.with(CapOps::RETENTION_BYPASS),
            CapOps::LEGAL_HOLD.with(CapOps::RETENTION),
            CapOps::TAG.with(CapOps::RETENTION),
            CapOps::RETENTION.with(CapOps::READ),
        ] {
            assert!(check_ops(CapKind::ObjectMetadata, ops).is_err(), "{ops:?}");
        }
        for kind in [
            CapKind::ObjectRead,
            CapKind::ObjectStage,
            CapKind::ObjectPublish,
            CapKind::MetadataRead,
            CapKind::ObjectDelete,
            CapKind::BucketAdmin,
            CapKind::WriterLock,
        ] {
            assert!(check_ops(kind, CapOps::RETENTION).is_err(), "{kind:?}");
            assert!(
                check_ops(kind, CapOps::RETENTION.with(CapOps::RETENTION_BYPASS)).is_err(),
                "{kind:?}"
            );
        }
    }

    /// S4.6 Object Lock slice 1 (the SEAM-14 owner's condition 1): ALLOW a kind 14 token of exactly `LEGAL_HOLD`;
    /// DENY `TAG | LEGAL_HOLD`, `LEGAL_HOLD` with any other op, and `LEGAL_HOLD` on every other kind.
    #[test]
    fn kind_14_carries_legal_hold_alone_and_never_with_tag() {
        assert!(check_ops(CapKind::ObjectMetadata, CapOps::LEGAL_HOLD).is_ok());
        for ops in [
            CapOps::TAG.with(CapOps::LEGAL_HOLD),
            CapOps::LEGAL_HOLD.with(CapOps::READ),
            CapOps::LEGAL_HOLD.with(CapOps::DELETE),
        ] {
            assert!(check_ops(CapKind::ObjectMetadata, ops).is_err(), "{ops:?}");
        }
        for kind in [
            CapKind::ObjectRead,
            CapKind::ObjectStage,
            CapKind::ObjectPublish,
            CapKind::MetadataRead,
            CapKind::ObjectDelete,
            CapKind::BucketAdmin,
            CapKind::WriterLock,
        ] {
            assert!(check_ops(kind, CapOps::LEGAL_HOLD).is_err(), "{kind:?}");
        }
    }
}
