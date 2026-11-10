//! The first owner's S3 secret, sealed to the bootstrap statement's `owner_recipient` (R-CRED; nv-stx7's SEAM-13 and
//! SEAM-14 rulings of 10 November 2026, A2 and A3; nv-stx5's and nv-stx's SEAM-03 rulings, point 1).
//!
//! Storage mints the cluster's first owner credential at the first-tenant latch. Its 30-byte secret is sealed twice in
//! that one transaction: under the ring's `Active` member for the credential record (`0x08`, SEAM-14), and here, with
//! HPKE base mode to the statement's v2 key 11, for delivery. The sealed form is the latch row's field 8, so it commits
//! with the credential and is never plaintext at rest (SEAM-17 0.16). Only the holder of the recipient's private key
//! (the statement issuer's tooling, `provision-identity bootstrap-open`) can open it; storage never can.
//!
//! - **Suite.** DHKEM(P-256, HKDF-SHA256) / HKDF-SHA256 / AES-256-GCM, rustls's `DH_KEM_P256_HKDF_SHA256_AES_256`, the
//!   secret rings' suite. Its ephemeral key comes from aws-lc's OS-seeded generator.
//! - **Binding.** HPKE `info` binds the statement's payload digest; the AEAD AAD binds the tenant, namespace, principal,
//!   credential and access key ID ([`OwnerBinding`]), so a blob moved to another latch, statement or credential does
//!   not open.
//! - **Fixed size.** The sealed form is `enc (65) || ciphertext (30) || tag (16)`, exactly [`SEALED_OWNER_LEN`] bytes;
//!   any other length is refused before anything is opened.
//!
//! The plaintext lives only in [`Zeroizing`] buffers, and no `Debug` output or error names it (SEAM-13 INV-ID-14;
//! SEAM-14 INV-AUZ-42).

use nv_stx_dcbor::DValue;
use rustls::crypto::aws_lc_rs::hpke::DH_KEM_P256_HKDF_SHA256_AES_256 as SUITE;
use rustls::crypto::hpke::{Hpke, HpkePublicKey};

use crate::bootstrap::recipient_point;
use crate::keystore::{FileKeyStore, KeyStoreError, Zeroizing};

/// The S3 secret's length (SEAM-14 `SECRET_LEN`: 30 bytes, 40 base64 characters).
pub const OWNER_SECRET_LEN: usize = 30;
/// The DHKEM(P-256) encapsulated key: an uncompressed point.
const ENC_LEN: usize = 65;
/// The AES-256-GCM tag.
const TAG_LEN: usize = 16;
/// The sealed secret's exact length.
pub const SEALED_OWNER_LEN: usize = ENC_LEN + OWNER_SECRET_LEN + TAG_LEN;

/// The label of the HPKE `info` binding.
const INFO_LABEL: &str = "nv-stx/first-owner/v1/info";
/// The label of the AEAD AAD binding.
const AAD_LABEL: &str = "nv-stx/first-owner/v1/aad";

/// What one sealed owner secret is bound to: the statement and the credential it was minted for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnerBinding<'a> {
    /// The verified statement's payload digest (`VerifiedBootstrap::payload_digest`), as the latch records it.
    pub statement_digest: [u8; 32],
    /// The latched tenant's ID bytes.
    pub tenant: [u8; 16],
    /// The latched namespace's ID bytes.
    pub namespace: [u8; 16],
    /// The owner principal's ID bytes.
    pub principal: [u8; 16],
    /// The owner credential's ID bytes.
    pub credential: [u8; 16],
    /// The credential's access key ID (not secret).
    pub access_key_id: &'a str,
}

/// Why a seal or an open failed. Names no key or secret bytes.
#[derive(Debug)]
#[non_exhaustive]
pub enum OwnerSealError {
    /// The recipient is not a P-256 SubjectPublicKeyInfo with a valid point.
    BadRecipient,
    /// The sealed form is not exactly [`SEALED_OWNER_LEN`] bytes.
    BadLength,
    /// The binding does not encode, or HPKE failed to seal.
    SealFailed,
    /// The wrong key, or a blob, statement or binding that is not the one sealed.
    OpenFailed,
    /// The key store refused (the key name, the store's ownership).
    Store(KeyStoreError),
    /// An [`OwnerDelivery`] that does not decode (an unknown or missing key, a wrong size).
    BadRecord,
}

impl core::fmt::Display for OwnerSealError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            OwnerSealError::BadRecipient => f.write_str("owner recipient is not a P-256 key"),
            OwnerSealError::BadLength => f.write_str("sealed owner secret has the wrong length"),
            OwnerSealError::SealFailed => f.write_str("owner secret seal failed"),
            OwnerSealError::OpenFailed => f.write_str("owner secret does not open with this key"),
            OwnerSealError::Store(e) => write!(f, "key store: {e}"),
            OwnerSealError::BadRecord => f.write_str("not a first-owner delivery record"),
        }
    }
}

impl std::error::Error for OwnerSealError {}

fn info(b: &OwnerBinding<'_>) -> Result<Vec<u8>, OwnerSealError> {
    nv_stx_dcbor::encode(&DValue::Array(vec![
        DValue::text(INFO_LABEL),
        DValue::Bytes(b.statement_digest.to_vec()),
    ]))
    .map_err(|_| OwnerSealError::SealFailed)
}

fn aad(b: &OwnerBinding<'_>) -> Result<Vec<u8>, OwnerSealError> {
    nv_stx_dcbor::encode(&DValue::Array(vec![
        DValue::text(AAD_LABEL),
        DValue::Bytes(b.tenant.to_vec()),
        DValue::Bytes(b.namespace.to_vec()),
        DValue::Bytes(b.principal.to_vec()),
        DValue::Bytes(b.credential.to_vec()),
        DValue::text(b.access_key_id),
    ]))
    .map_err(|_| OwnerSealError::SealFailed)
}

/// Seals `secret` to `recipient_spki` (the statement's v2 key 11) under `binding`.
///
/// # Errors
/// [`OwnerSealError::BadRecipient`], [`OwnerSealError::SealFailed`].
pub fn seal_owner_secret(
    recipient_spki: &[u8],
    binding: &OwnerBinding<'_>,
    secret: &[u8; OWNER_SECRET_LEN],
) -> Result<[u8; SEALED_OWNER_LEN], OwnerSealError> {
    let point = recipient_point(recipient_spki).map_err(|_| OwnerSealError::BadRecipient)?;
    let (info, aad) = (info(binding)?, aad(binding)?);
    // SEAM-13 INV-ID-14: base mode to the issuer's key; the ephemeral key is aws-lc's, from the OS generator
    let (enc, ct) = SUITE
        .seal(&info, &aad, secret, &HpkePublicKey(point.to_vec()))
        .map_err(|_| OwnerSealError::SealFailed)?;
    let mut out = [0u8; SEALED_OWNER_LEN];
    if enc.0.len() != ENC_LEN || ct.len() != OWNER_SECRET_LEN + TAG_LEN {
        return Err(OwnerSealError::SealFailed);
    }
    out[..ENC_LEN].copy_from_slice(&enc.0);
    out[ENC_LEN..].copy_from_slice(&ct);
    Ok(out)
}

/// The largest encoded [`OwnerDelivery`].
pub const DELIVERY_CAP: usize = 512;

const D_VERSION: u64 = 1;
const D_DIGEST: u64 = 2;
const D_TENANT: u64 = 3;
const D_NAMESPACE: u64 = 4;
const D_PRINCIPAL: u64 = 5;
const D_CREDENTIAL: u64 = 6;
const D_ACCESS_KEY_ID: u64 = 7;
const D_SEALED: u64 = 8;

/// What `nv-stx-storage first-owner` hands the operator (nv-stx3's SEAM-17 ruling, B1): the latch's owner fields, with
/// the secret only in its sealed form. `provision-identity bootstrap-open` rebuilds the [`OwnerBinding`] from this
/// record, never from its own arguments (nv-stx7, A3). An `nvstx-dcbor-v1` map, keys 1-8, all required.
#[derive(Clone, PartialEq, Eq)]
pub struct OwnerDelivery {
    pub statement_digest: [u8; 32],
    pub tenant: [u8; 16],
    pub namespace: [u8; 16],
    pub principal: [u8; 16],
    pub credential: [u8; 16],
    pub access_key_id: String,
    pub sealed: [u8; SEALED_OWNER_LEN],
}

impl core::fmt::Debug for OwnerDelivery {
    // SEAM-14 INV-AUZ-42: the sealed bytes are shown by length only (nv-stx, SEAM-03 point 5)
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OwnerDelivery")
            .field("access_key_id", &self.access_key_id)
            .field("sealed_len", &self.sealed.len())
            .finish_non_exhaustive()
    }
}

impl OwnerDelivery {
    /// The binding the secret was sealed under.
    pub fn binding(&self) -> OwnerBinding<'_> {
        OwnerBinding {
            statement_digest: self.statement_digest,
            tenant: self.tenant,
            namespace: self.namespace,
            principal: self.principal,
            credential: self.credential,
            access_key_id: &self.access_key_id,
        }
    }

    /// The canonical bytes.
    ///
    /// # Errors
    /// [`OwnerSealError::SealFailed`] when the map does not encode.
    pub fn encode(&self) -> Result<Vec<u8>, OwnerSealError> {
        let b = |v: &[u8]| DValue::Bytes(v.to_vec());
        nv_stx_dcbor::encode(&DValue::Map(vec![
            (DValue::Uint(D_VERSION), DValue::Uint(1)),
            (DValue::Uint(D_DIGEST), b(&self.statement_digest)),
            (DValue::Uint(D_TENANT), b(&self.tenant)),
            (DValue::Uint(D_NAMESPACE), b(&self.namespace)),
            (DValue::Uint(D_PRINCIPAL), b(&self.principal)),
            (DValue::Uint(D_CREDENTIAL), b(&self.credential)),
            (
                DValue::Uint(D_ACCESS_KEY_ID),
                DValue::text(&self.access_key_id),
            ),
            (DValue::Uint(D_SEALED), b(&self.sealed)),
        ]))
        .map_err(|_| OwnerSealError::SealFailed)
    }

    /// Decodes a record: strict, every key 1-8 present with its exact size, nothing else.
    ///
    /// # Errors
    /// [`OwnerSealError::BadRecord`]; [`OwnerSealError::BadLength`] for a sealed field of another length.
    pub fn decode(bytes: &[u8]) -> Result<Self, OwnerSealError> {
        let bad = || OwnerSealError::BadRecord;
        let DValue::Map(m) = nv_stx_dcbor::decode(bytes, DELIVERY_CAP).map_err(|_| bad())? else {
            return Err(bad());
        };
        if m.len() != 8 {
            return Err(bad());
        }
        let get = |k: u64| {
            m.iter()
                .find_map(|(n, v)| matches!(n, DValue::Uint(x) if *x == k).then_some(v))
                .ok_or_else(bad)
        };
        let bytes_of = |k: u64| match get(k)? {
            DValue::Bytes(v) => Ok(v.as_slice()),
            _ => Err(bad()),
        };
        let id = |k: u64| <[u8; 16]>::try_from(bytes_of(k)?).map_err(|_| bad());
        if !matches!(get(D_VERSION)?, DValue::Uint(1)) {
            return Err(bad());
        }
        let DValue::Text(access_key_id) = get(D_ACCESS_KEY_ID)? else {
            return Err(bad());
        };
        Ok(Self {
            statement_digest: <[u8; 32]>::try_from(bytes_of(D_DIGEST)?).map_err(|_| bad())?,
            tenant: id(D_TENANT)?,
            namespace: id(D_NAMESPACE)?,
            principal: id(D_PRINCIPAL)?,
            credential: id(D_CREDENTIAL)?,
            access_key_id: access_key_id.clone(),
            sealed: <[u8; SEALED_OWNER_LEN]>::try_from(bytes_of(D_SEALED)?)
                .map_err(|_| OwnerSealError::BadLength)?,
        })
    }
}

/// Opens `sealed` with the private key `key_name` of `store` (it never leaves the store) under `binding`.
///
/// # Errors
/// [`OwnerSealError::BadLength`] before anything is opened; [`OwnerSealError::OpenFailed`] for another key, blob,
/// statement or binding; [`OwnerSealError::Store`].
pub fn open_owner_secret(
    store: &FileKeyStore,
    key_name: &str,
    binding: &OwnerBinding<'_>,
    sealed: &[u8],
) -> Result<Zeroizing<[u8; OWNER_SECRET_LEN]>, OwnerSealError> {
    // SEAM-03 INV-MD-12 (nv-stx5, nv-stx, point 1): exactly the sealed length, refused before the open
    let (Some(enc), Some(ct)) = (sealed.get(..ENC_LEN), sealed.get(ENC_LEN..)) else {
        return Err(OwnerSealError::BadLength);
    };
    if sealed.len() != SEALED_OWNER_LEN {
        return Err(OwnerSealError::BadLength);
    }
    let (info, aad) = (info(binding)?, aad(binding)?);
    let pt = store
        .hpke_open(key_name, SUITE, enc, &info, &aad, ct)
        .map_err(|e| match e {
            KeyStoreError::Crypto => OwnerSealError::OpenFailed,
            other => OwnerSealError::Store(other),
        })?;
    let mut out = Zeroizing::new([0u8; OWNER_SECRET_LEN]);
    if pt.len() != OWNER_SECRET_LEN {
        return Err(OwnerSealError::OpenFailed);
    }
    out.copy_from_slice(&pt);
    Ok(out)
}
