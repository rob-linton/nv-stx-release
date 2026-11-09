//! The authority signing key (AuSK) in the state store (SEAM-22 §3.5 "Private part sealed under SEK", §3.12 Meta
//! "plaintext, signed by AuSK").
//!
//! - **Sealed record**: the AuSK private key (PKCS#8 v1, as aws-lc emits it) is stored only as an [`AuskRecord`] at
//!   `01 ‖ "ausk" ‖ key_id`, wrapped with `kms-kwp-ctx-v1` under the SEK and the `SealContext` (0x0201) of
//!   [`ausk_seal_context`], and the record itself is a family `0x01` value, so `kms-store-gcm-v1` seals it again. The
//!   store file never holds the key in plaintext.
//! - **Signer**: [`AuthoritySigner`] is injected into the store the way [`SekSource`](super::store::SekSource) is;
//!   [`AuskSigner`] keeps the PKCS#8 in a locked arena slot.
//! - **Meta signature**: the input is `"nvstx-kms-store-meta-v1" ‖ store_format u16 ‖ StoreMetaRecord bytes`, the list
//!   uses the unseal manifest's `RecordSignature` form (SEAM-22 §3.14, SEAM-15 §3.18), and an `ml-dsa-65` entry is
//!   refused as not implemented until M2, as in the manifest and the bundle.

use core::fmt;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use nv_stx_kms_proto::registry::SigAlg;
use nv_stx_types::canon::{Reader, Writer};

use crate::hierarchy::{
    HierarchyError, Id16, KEY_LEN, SealContext, kwp_ctx_v1_unwrap, kwp_ctx_v1_wrap,
};
use crate::seal::manifest::{
    MAX_SIGNATURES, ManifestSigError, P384_SEC1_LEN, PinnedKey, RecordSignature,
    verify_record_signatures,
};
use crate::secret_memory::{SecretArena, SecretSlot};
use crate::state::codec::{Record, RecordError, enc, finish, prim, reader_for, writer_for};
use crate::state::families::Family;

/// Prefix of the Meta signing input; it separates the Meta signature from every other AuSK use (the manifest's is
/// `"nvstx-kms-unseal-manifest-v1"`).
pub const STORE_META_SIGNING_PREFIX: &[u8] = b"nvstx-kms-store-meta-v1";
/// `key_class` of the SEK→AuSK `SealContext`: the next code after `KeyClass::RecordSigning` (5), kept out of the lineage
/// `KeyClass` enum because an AuSK is never a lineage (chosen here; to reserve in the docs PR).
pub const AUSK_SEAL_KEY_CLASS: u16 = 6;
/// Struct code of [`AuskRecord`] (family 0x01; chosen here, no family 0x06 exists).
pub const AUSK_RECORD_STRUCT_CODE: u16 = 0x2206;
/// Largest AuSK PKCS#8 this store seals (aws-lc's P-384 PKCS#8 v1 is 185 bytes).
pub const MAX_AUSK_PKCS8: usize = 256;
/// Arena slot length an [`AuskSigner`] needs: a u16 length, then the PKCS#8.
pub const AUSK_SLOT_LEN: usize = 2 + MAX_AUSK_PKCS8;
/// Largest wrapped AuSK (`kms-kwp-ctx-v1`: 8-byte header plus the PKCS#8 padded to a multiple of 8).
const MAX_AUSK_WRAPPED: usize = MAX_AUSK_PKCS8 + 16;

/// The `SealContext` of the SEK→AuSK seal: authority, the AuSK `key_id` at version 1 (a rollover is a new `key_id`),
/// class [`AUSK_SEAL_KEY_CLASS`]; tenant, namespace and hierarchy are zero (the AuSK is authority-scoped) and so is
/// `recovery_generation` (the seal is under the SEK, not ARR).
pub fn ausk_seal_context(authority_id: Id16, key_id: Id16) -> SealContext {
    SealContext {
        authority_id,
        tenant_id: Id16::ZERO,
        namespace_id: Id16::ZERO,
        hierarchy_id: Id16::ZERO,
        key_class: AUSK_SEAL_KEY_CLASS,
        key_id,
        key_version: 1,
        recovery_generation: 0,
    }
}

/// Why an AuSK signer could not be built or could not sign. Carries no key material.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignerError {
    /// No locked arena slot, or one shorter than [`AUSK_SLOT_LEN`].
    Arena,
    /// The PKCS#8 is not an ECDSA P-384 key this release accepts, or is longer than [`MAX_AUSK_PKCS8`].
    KeyRejected,
    /// The crypto library refused to sign.
    Sign,
}

impl fmt::Display for SignerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SignerError::Arena => "AuSK: no locked arena slot of the needed size",
            SignerError::KeyRejected => "AuSK: not an accepted ECDSA P-384 PKCS#8 key",
            SignerError::Sign => "AuSK: signing failed",
        })
    }
}

impl std::error::Error for SignerError {}

/// The authority's signing key as the store uses it: signs every Meta write (SEAM-22 §3.12). In production the key is
/// the unsealed AuSK ([`AuskSigner`]).
pub trait AuthoritySigner: Send + Sync {
    /// The AuSK `key_id` its signature entries name.
    fn key_id(&self) -> Id16;
    /// Its ECDSA P-384 public key, SEC1 uncompressed (97 bytes); the store checks it against the pinned set.
    fn public_key(&self) -> &[u8];
    /// SEAM-15 §3.18 `0x0001 ecdsa-p384-sha384`: an ASN.1 DER signature over SHA-384 of `input`.
    ///
    /// # Errors
    /// [`SignerError`].
    fn sign_ecdsa_p384(&self, input: &[u8]) -> Result<Vec<u8>, SignerError>;
}

/// The unsealed AuSK: its PKCS#8 in one locked, non-dumpable arena slot (SEAM-22 INV-KMS-31), and its public key.
pub struct AuskSigner {
    key_id: Id16,
    public_key: Vec<u8>,
    slot: SecretSlot,
    rng: SystemRandom,
}

impl fmt::Debug for AuskSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuskSigner")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

impl AuskSigner {
    /// Generates a new AuSK (genesis) into a slot of `arena`.
    ///
    /// # Errors
    /// [`SignerError`].
    pub fn generate(arena: &SecretArena, key_id: Id16) -> Result<AuskSigner, SignerError> {
        let rng = SystemRandom::new();
        // SEAM-15 OD-KEY-23: aws-lc builds the key in its own heap; its PKCS#8 document is zeroized on drop.
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &rng)
            .map_err(|_| SignerError::KeyRejected)?;
        AuskSigner::from_pkcs8(arena, key_id, doc.as_ref())
    }

    /// A signer of the AuSK `pkcs8` (copied into a slot of `arena`; the caller zeroizes its own copy).
    ///
    /// # Errors
    /// [`SignerError::KeyRejected`] for anything but an ECDSA P-384 PKCS#8 of at most [`MAX_AUSK_PKCS8`] bytes;
    /// [`SignerError::Arena`] when no slot of [`AUSK_SLOT_LEN`] bytes is free.
    pub fn from_pkcs8(
        arena: &SecretArena,
        key_id: Id16,
        pkcs8: &[u8],
    ) -> Result<AuskSigner, SignerError> {
        let len = u16::try_from(pkcs8.len())
            .ok()
            .filter(|_| pkcs8.len() <= MAX_AUSK_PKCS8)
            .ok_or(SignerError::KeyRejected)?;
        if key_id == Id16::ZERO {
            return Err(SignerError::KeyRejected);
        }
        // SEAM-15 OD-KEY-23: the parsed key pair is aws-lc state in its own heap, outside the locked arena; it lives
        // only for this check and each signature.
        let public_key = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, pkcs8)
            .map_err(|_| SignerError::KeyRejected)?
            .public_key()
            .as_ref()
            .to_vec();
        if public_key.len() != P384_SEC1_LEN {
            return Err(SignerError::KeyRejected);
        }
        if arena.slot_len() < AUSK_SLOT_LEN {
            return Err(SignerError::Arena);
        }
        let mut slot = arena.alloc().map_err(|_| SignerError::Arena)?;
        // SEAM-22 INV-KMS-31: the unsealed AuSK private key lives only in the locked, non-dumpable arena.
        slot.fill(|s| {
            let (head, tail) = s.split_at_mut_checked(2)?;
            head.copy_from_slice(&len.to_be_bytes());
            tail.get_mut(..pkcs8.len())
                .map(|d| d.copy_from_slice(pkcs8))
        })
        .flatten()
        .ok_or(SignerError::Arena)?;
        Ok(AuskSigner {
            key_id,
            public_key,
            slot,
            rng: SystemRandom::new(),
        })
    }

    /// Runs `f` on the PKCS#8 in the slot.
    fn with_pkcs8<R>(&self, f: impl FnOnce(&[u8]) -> R) -> Option<R> {
        self.slot
            .expose(|s| {
                let (head, tail) = s.split_at_checked(2)?;
                let n = usize::from(u16::from_be_bytes([
                    head.first().copied()?,
                    head.get(1).copied()?,
                ]));
                tail.get(..n).map(f)
            })
            .flatten()
    }

    /// Wraps the PKCS#8 with `kms-kwp-ctx-v1` under `sek` and `ctx` (the [`AuskRecord`] `wrapped` field).
    pub(crate) fn seal(
        &self,
        sek: &[u8; KEY_LEN],
        ctx: &SealContext,
    ) -> Result<Vec<u8>, HierarchyError> {
        self.with_pkcs8(|p| kwp_ctx_v1_wrap(sek, ctx, p))
            .unwrap_or(Err(HierarchyError::Crypto))
    }

    /// Unwraps a sealed AuSK into a slot of `arena`.
    ///
    /// # Errors
    /// `Err(None)` when the wrapped bytes do not open under `sek` and `ctx`; `Err(Some(_))` when the key is refused or
    /// no slot is free.
    pub(crate) fn unseal(
        arena: &SecretArena,
        key_id: Id16,
        sek: &[u8; KEY_LEN],
        ctx: &SealContext,
        wrapped: &[u8],
    ) -> Result<AuskSigner, Option<SignerError>> {
        let pkcs8 = kwp_ctx_v1_unwrap(sek, ctx, wrapped).map_err(|_| None)?;
        AuskSigner::from_pkcs8(arena, key_id, &pkcs8).map_err(Some)
    }
}

impl AuthoritySigner for AuskSigner {
    fn key_id(&self) -> Id16 {
        self.key_id
    }

    fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    fn sign_ecdsa_p384(&self, input: &[u8]) -> Result<Vec<u8>, SignerError> {
        self.with_pkcs8(|p| {
            // SEAM-15 OD-KEY-23: aws-lc parses the key into its own heap for this one signature and frees it on drop;
            // only the PKCS#8 stays resident, in the locked arena. Costs a key parse per Meta write (to be measured).
            let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, p)
                .map_err(|_| SignerError::KeyRejected)?;
            kp.sign(&self.rng, input)
                .map(|s| s.as_ref().to_vec())
                .map_err(|_| SignerError::Sign)
        })
        .unwrap_or(Err(SignerError::Arena))
    }
}

// ---------------------------------------------------------------------------------------------------------------
// 0x2206 AuskRecord (family 0x01)

/// A sealed AuSK (struct 0x2206, key `01 ‖ "ausk" ‖ key_id`; chosen here). Holds no plaintext key byte.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuskRecord {
    /// The AuSK `key_id` (non-zero; equals the key's suffix).
    pub key_id: Id16,
    /// Its algorithm (`ecdsa-p384-sha384` in M1).
    pub sig_alg: SigAlg,
    /// The `SekGeneration` the key is wrapped under (non-zero).
    pub sek_generation: u32,
    /// The public key (for ECDSA P-384, SEC1 uncompressed, 97 bytes).
    pub public_key: Vec<u8>,
    /// `kms-kwp-ctx-v1(SEK, ausk_seal_context(authority, key_id), PKCS#8)`.
    pub wrapped: Vec<u8>,
}

impl AuskRecord {
    fn check(&self) -> Result<(), RecordError> {
        if self.key_id == Id16::ZERO {
            return Err(RecordError::Invalid("key_id"));
        }
        if self.sek_generation == 0 {
            return Err(RecordError::Invalid("sek_generation"));
        }
        let ecdsa_ok =
            self.public_key.len() == P384_SEC1_LEN && self.public_key.first() == Some(&0x04);
        if (self.sig_alg == SigAlg::EcdsaP384Sha384 && !ecdsa_ok) || self.public_key.is_empty() {
            return Err(RecordError::Invalid("public_key"));
        }
        if self.wrapped.is_empty() || self.wrapped.len() > MAX_AUSK_WRAPPED {
            return Err(RecordError::Invalid("wrapped"));
        }
        Ok(())
    }
}

impl Record for AuskRecord {
    const FAMILY: Family = Family::Authority;
    const STRUCT_CODE: u16 = AUSK_RECORD_STRUCT_CODE;

    fn to_record_bytes(&self) -> Result<Vec<u8>, RecordError> {
        self.check()?;
        let mut w = writer_for::<Self>();
        w.raw(&self.key_id.0);
        w.u16(self.sig_alg.code());
        w.u32(self.sek_generation);
        enc(w.bytes16(&self.public_key), "public_key")?;
        enc(w.bytes16(&self.wrapped), "wrapped")?;
        Ok(w.into_bytes())
    }

    fn from_record_bytes(bytes: &[u8]) -> Result<Self, RecordError> {
        let mut r = reader_for::<Self>(bytes)?;
        let key_id = Id16(prim(r.array())?);
        let code = prim(r.u16())?;
        let sig_alg = SigAlg::from_code(code).map_err(|_| RecordError::UnknownVariant {
            kind: "SigAlg",
            code,
        })?;
        let sek_generation = prim(r.u32())?;
        let public_key = prim(r.bytes16())?.to_vec();
        let wrapped = prim(r.bytes16())?.to_vec();
        finish(&r)?;
        let rec = AuskRecord {
            key_id,
            sig_alg,
            sek_generation,
            public_key,
            wrapped,
        };
        rec.check()?;
        Ok(rec)
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The Meta signature

/// Why `Meta` is not authenticated by its AuSK signature (`KMS_STATE_CORRUPT`; quarantine).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetaSigFault {
    /// No signature beside the Meta record.
    Missing,
    /// The signature list does not decode (count, order, a zero ID, an empty signature, trailing bytes).
    Malformed,
    /// An entry names no pinned key of its algorithm, or the pinned set is empty.
    NotPinned,
    /// The pinned public key is not a SEC1 P-384 point.
    BadPublicKey,
    /// A signature does not verify over Meta.
    BadSignature,
    /// An entry's algorithm cannot be verified in this release (`ml-dsa-65` before M2).
    Unsupported,
}

impl From<ManifestSigError> for MetaSigFault {
    fn from(e: ManifestSigError) -> Self {
        match e {
            ManifestSigError::Encoding(_) => MetaSigFault::Malformed,
            ManifestSigError::NoPinnedKey => MetaSigFault::NotPinned,
            ManifestSigError::BadPublicKey => MetaSigFault::BadPublicKey,
            ManifestSigError::Unsupported => MetaSigFault::Unsupported,
            ManifestSigError::BadSignature | ManifestSigError::Sign => MetaSigFault::BadSignature,
        }
    }
}

/// `"nvstx-kms-store-meta-v1" ‖ store_format u16 ‖ StoreMetaRecord bytes`: every Meta value but the signature.
pub fn meta_signing_input(store_format: u16, meta: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(STORE_META_SIGNING_PREFIX.len() + 2 + meta.len());
    v.extend_from_slice(STORE_META_SIGNING_PREFIX);
    v.extend_from_slice(&store_format.to_be_bytes());
    v.extend_from_slice(meta);
    v
}

/// The signature list: u32 count `1..=2`, then per entry `sig_alg u16 ‖ signer_key_id (16, non-zero) ‖ signature
/// (u16 length, non-empty)`, strictly ascending by `sig_alg` (the unseal manifest's `signatures` field, SEAM-22 §3.14).
pub fn encode_meta_signatures(sigs: &[RecordSignature]) -> Result<Vec<u8>, RecordError> {
    check_signatures(sigs)?;
    let mut w = Writer::new();
    w.u32(u32::try_from(sigs.len()).map_err(|_| RecordError::Invalid("signatures"))?);
    for s in sigs {
        w.u16(s.sig_alg.code());
        w.raw(&s.signer_key_id.0);
        enc(w.bytes16(&s.signature), "signatures")?;
    }
    Ok(w.into_bytes())
}

/// Decodes exactly the bytes [`encode_meta_signatures`] writes.
///
/// # Errors
/// [`RecordError`] for any other bytes.
pub fn decode_meta_signatures(bytes: &[u8]) -> Result<Vec<RecordSignature>, RecordError> {
    let mut r = Reader::new(bytes);
    let n = prim(r.u32())?;
    if n == 0 || n > MAX_SIGNATURES {
        return Err(RecordError::Malformed);
    }
    let mut sigs = Vec::with_capacity(2);
    for _ in 0..n {
        let code = prim(r.u16())?;
        let sig_alg = SigAlg::from_code(code).map_err(|_| RecordError::UnknownVariant {
            kind: "SigAlg",
            code,
        })?;
        let signer_key_id = Id16(prim(r.array())?);
        let signature = prim(r.bytes16())?.to_vec();
        sigs.push(RecordSignature {
            sig_alg,
            signer_key_id,
            signature,
        });
    }
    prim(r.finish())?;
    check_signatures(&sigs)?;
    Ok(sigs)
}

fn check_signatures(sigs: &[RecordSignature]) -> Result<(), RecordError> {
    let n = u32::try_from(sigs.len()).unwrap_or(u32::MAX);
    if n == 0 || n > MAX_SIGNATURES {
        return Err(RecordError::Invalid("signatures"));
    }
    if sigs
        .iter()
        .any(|s| s.signer_key_id == Id16::ZERO || s.signature.is_empty())
        || sigs
            .windows(2)
            .any(|w| matches!(w, [a, b] if a.sig_alg.code() >= b.sig_alg.code()))
    {
        return Err(RecordError::Invalid("signatures"));
    }
    Ok(())
}

/// Signs Meta with `signer` and returns the encoded signature list (one ECDSA P-384 entry in M1).
pub(crate) fn sign_meta(
    signer: &dyn AuthoritySigner,
    store_format: u16,
    meta: &[u8],
) -> Result<Vec<u8>, SignerError> {
    let input = meta_signing_input(store_format, meta);
    let sig = RecordSignature {
        sig_alg: SigAlg::EcdsaP384Sha384,
        signer_key_id: signer.key_id(),
        signature: signer.sign_ecdsa_p384(&input)?,
    };
    encode_meta_signatures(&[sig]).map_err(|_| SignerError::Sign)
}

/// Verifies Meta's signature list `sig` against `pinned`; needs no SEK, so a sealed member runs it before unseal.
pub(crate) fn verify_meta(
    store_format: u16,
    meta: &[u8],
    sig: Option<&[u8]>,
    pinned: &[PinnedKey<'_>],
) -> Result<(), MetaSigFault> {
    // SEAM-22 INV-KMS-29: Meta's plaintext floor and stamp are trusted only under a pinned AuSK signature; an empty
    // pinned set trusts nothing.
    if pinned.is_empty() {
        return Err(MetaSigFault::NotPinned);
    }
    let sigs = decode_meta_signatures(sig.ok_or(MetaSigFault::Missing)?)
        .map_err(|_| MetaSigFault::Malformed)?;
    verify_record_signatures(&meta_signing_input(store_format, meta), &sigs, pinned)
        .map_err(MetaSigFault::from)
}
