//! KEY_CONTEXT and WRAPPED_DEK values (SEAM-15 §3.7.1, §3.7.4; byte positions SEAM-04 §3.9) and the derivation of
//! `WrapContext v1` from them (§3.7.2).
//!
//! `nv-stx-format` frames the TLVs (types, flags, KEY_CONTEXT length 40, WRAPPED_DEK length ≥ 32); this module
//! decodes the **values** and gives them their SEAM-15 meaning. A reader of a record, the KMS answering `UnwrapDeks`
//! and a superseding-envelope check all re-derive the wrap context from these fields and the record header, never from
//! a client's claim (SEAM-22 §3.10 "Remote operations").
//!
//! KEY_CONTEXT (40 B): `envelope_version u16 ‖ key_purpose u16 ‖ reserved u32 ‖ key_provider_id[16] ‖
//! bucket_encryption_profile_id[16]`.
//!
//! WRAPPED_DEK: `wrap_alg u16 ‖ wrapped_dek_len u16 ‖ reserved u32 ‖ key_id[16] ‖ key_version u64 ‖
//! wrapped_dek[wrapped_dek_len] ‖ sub-TLVs`, each sub-TLV `type u16 ‖ len u16 ‖ value[len]`, sorted by type, no
//! duplicates (§3.7.4).

use std::fmt;

use nv_stx_types::canon::{Cbe, Reader, Writer};
use nv_stx_types::id::{BucketEncryptionProfileId, KeyAuthorityId, KeyId, SecurityDomainId};
use nv_stx_types::profile::ProfileRef;
use nv_stx_types::scope::NamespaceScope;

use crate::keyref::KeyVersion;
use crate::registry::{KeyPurpose, PurposeError, ReleaseMode, SigAlg, SigAlgError};
use crate::wrap_context::{
    ENVELOPE_VERSION, WrapAlg, WrapAlgError, WrapContext, WrapContextError, WrapContextFields,
};

/// KEY_CONTEXT value length.
pub const KEY_CONTEXT_LEN: usize = 40;
/// Fixed WRAPPED_DEK prefix before `wrapped_dek`.
pub const WRAPPED_DEK_PREFIX_LEN: usize = 32;
/// Sub-TLV `RELEASE_MODE`.
pub const SUBTLV_RELEASE_MODE: u16 = 0x0001;
/// Sub-TLV `KEY_RECORD_SIG_ALG`.
pub const SUBTLV_KEY_RECORD_SIG_ALG: u16 = 0x0002;
/// Sub-TLV `RELEASE_TRANSPORT`.
pub const SUBTLV_RELEASE_TRANSPORT: u16 = 0x0003;

/// Why an envelope value is refused, one variant per rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EnvelopeError {
    /// KEY_CONTEXT is not exactly 40 bytes.
    Length(usize),
    /// `envelope_version` is not 1.
    EnvelopeVersion(u16),
    /// The purpose code is refused by the §3.4 registry.
    Purpose(PurposeError),
    /// A `reserved` field is not zero.
    ReservedNonZero,
    /// `key_provider_id` is all-zero.
    ZeroProvider,
    /// `bucket_encryption_profile_id` is all-zero.
    ZeroBep,
    /// WRAPPED_DEK is shorter than its fixed prefix plus `wrapped_dek_len`.
    Truncated,
    /// The wrap algorithm is refused.
    WrapAlg(WrapAlgError),
    /// `wrapped_dek_len` differs from the fixed output length of `wrap_alg`.
    WrappedLength {
        /// The algorithm.
        alg: WrapAlg,
        /// The length found.
        len: u16,
    },
    /// `key_id` is all-zero.
    ZeroKeyId,
    /// `key_version` is 0.
    ZeroVersion,
    /// A sub-TLV header or value runs past the end.
    SubTlvTruncated,
    /// Sub-TLVs are not in strictly ascending type order (unsorted or duplicate).
    SubTlvOrder,
    /// A known sub-TLV has the wrong length.
    SubTlvLength(u16),
    /// `RELEASE_MODE` carries an unregistered mode.
    ReleaseMode(u8),
    /// `RELEASE_MODE` reserved bytes are not zero.
    ReleaseModeReserved,
    /// `KEY_RECORD_SIG_ALG` carries a refused algorithm.
    SigAlg(SigAlgError),
    /// `RELEASE_TRANSPORT` is not exactly one well-formed `ProfileRef`.
    ProfileRef,
    /// A confidential-layer sub-TLV (`0x8000-0x8FFF`), rejected by baseline readers.
    Confidential(u16),
    /// An unregistered sub-TLV type.
    UnknownSubTlv(u16),
    /// The required `RELEASE_MODE` sub-TLV is missing.
    MissingReleaseMode,
}

impl fmt::Display for EnvelopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "key envelope refused: {self:?}")
    }
}

impl std::error::Error for EnvelopeError {}

/// The KEY_CONTEXT value (SEAM-15 §3.7.1); `envelope_version` is always 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyContext {
    /// The key purpose (`object-record` for payload records).
    pub purpose: KeyPurpose,
    /// The authority that issued the wrapping key.
    pub key_provider: KeyAuthorityId,
    /// The writer's bucket encryption profile.
    pub bep: BucketEncryptionProfileId,
}

impl KeyContext {
    /// The canonical 40 bytes.
    pub fn to_bytes(&self) -> [u8; KEY_CONTEXT_LEN] {
        let mut w = Writer::new();
        w.u16(ENVELOPE_VERSION);
        w.u16(self.purpose.code());
        w.u32(0);
        w.raw(self.key_provider.as_bytes());
        w.raw(self.bep.as_bytes());
        let bytes = w.into_bytes();
        let mut out = [0u8; KEY_CONTEXT_LEN];
        // Fixed widths sum to 40, so the copy is exact.
        if bytes.len() == KEY_CONTEXT_LEN {
            out.copy_from_slice(&bytes);
        }
        out
    }

    /// Decodes exactly 40 bytes, checking the fields in order.
    ///
    /// # Errors
    /// The [`EnvelopeError`] naming the first rule broken.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, EnvelopeError> {
        if bytes.len() != KEY_CONTEXT_LEN {
            return Err(EnvelopeError::Length(bytes.len()));
        }
        let mut r = Reader::new(bytes);
        let short = |_| EnvelopeError::Length(bytes.len());
        let version = r.u16().map_err(short)?;
        // SEAM-15 INV-KEY-25: an unknown envelope version is refused before any key is issued.
        if version != ENVELOPE_VERSION {
            return Err(EnvelopeError::EnvelopeVersion(version));
        }
        let purpose =
            KeyPurpose::from_code(r.u16().map_err(short)?).map_err(EnvelopeError::Purpose)?;
        if r.u32().map_err(short)? != 0 {
            return Err(EnvelopeError::ReservedNonZero);
        }
        let key_provider = KeyAuthorityId::from_bytes(r.array().map_err(short)?)
            .map_err(|_| EnvelopeError::ZeroProvider)?;
        let bep = BucketEncryptionProfileId::from_bytes(r.array().map_err(short)?)
            .map_err(|_| EnvelopeError::ZeroBep)?;
        Ok(Self {
            purpose,
            key_provider,
            bep,
        })
    }
}

/// The WRAPPED_DEK value (SEAM-15 §3.7.1, §3.7.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrappedDek {
    /// The wrap algorithm.
    pub wrap_alg: WrapAlg,
    /// The wrapping key (IWK in mode 1, KEK in mode 2).
    pub key_id: KeyId,
    /// Its version.
    pub key_version: KeyVersion,
    /// The wrapped DEK; its length equals `wrap_alg.wrapped_len()`.
    pub wrapped: Vec<u8>,
    /// `RELEASE_MODE` (required): local unwrap (mode 1) or through the KMS (mode 2).
    pub release_mode: ReleaseMode,
    /// `KEY_RECORD_SIG_ALG` (required from M2).
    pub sig_alg: Option<SigAlg>,
    /// `RELEASE_TRANSPORT` (informational; never a decryption dependency).
    pub release_transport: Option<ProfileRef>,
}

impl WrappedDek {
    /// The canonical bytes, sub-TLVs in type order.
    ///
    /// # Errors
    /// `WrappedLength` if `wrapped` does not have the algorithm's fixed length; `ProfileRef` if the transport profile
    /// cannot be encoded.
    pub fn to_bytes(&self) -> Result<Vec<u8>, EnvelopeError> {
        let len = self.wrap_alg.wrapped_len();
        if self.wrapped.len() != usize::from(len) {
            return Err(EnvelopeError::WrappedLength {
                alg: self.wrap_alg,
                len: u16::try_from(self.wrapped.len()).unwrap_or(u16::MAX),
            });
        }
        let mut w = Writer::new();
        w.u16(self.wrap_alg.code());
        w.u16(len);
        w.u32(0);
        w.raw(self.key_id.as_bytes());
        w.u64(self.key_version.get());
        w.raw(&self.wrapped);
        w.u16(SUBTLV_RELEASE_MODE);
        w.u16(4);
        w.raw(&[self.release_mode.code(), 0, 0, 0]);
        if let Some(alg) = self.sig_alg {
            w.u16(SUBTLV_KEY_RECORD_SIG_ALG);
            w.u16(2);
            w.u16(alg.code());
        }
        if let Some(profile) = &self.release_transport {
            let value = profile.to_cbe_vec();
            let vlen = u16::try_from(value.len()).map_err(|_| EnvelopeError::ProfileRef)?;
            w.u16(SUBTLV_RELEASE_TRANSPORT);
            w.u16(vlen);
            w.raw(&value);
        }
        Ok(w.into_bytes())
    }

    /// Decodes a WRAPPED_DEK value.
    ///
    /// # Errors
    /// The [`EnvelopeError`] naming the first rule broken (prefix fields in order, then the sub-TLVs).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, EnvelopeError> {
        let mut r = Reader::new(bytes);
        let short = |_| EnvelopeError::Truncated;
        // SEAM-15 INV-KEY-25: an unknown, reserved or test-only wrap algorithm is refused.
        let wrap_alg =
            WrapAlg::from_code(r.u16().map_err(short)?).map_err(EnvelopeError::WrapAlg)?;
        let len = r.u16().map_err(short)?;
        if len != wrap_alg.wrapped_len() {
            return Err(EnvelopeError::WrappedLength { alg: wrap_alg, len });
        }
        if r.u32().map_err(short)? != 0 {
            return Err(EnvelopeError::ReservedNonZero);
        }
        let key_id =
            KeyId::from_bytes(r.array().map_err(short)?).map_err(|_| EnvelopeError::ZeroKeyId)?;
        let key_version =
            KeyVersion::new(r.u64().map_err(short)?).map_err(|_| EnvelopeError::ZeroVersion)?;
        let wrapped = r.take(usize::from(len)).map_err(short)?.to_vec();

        let mut release_mode = None;
        let mut sig_alg = None;
        let mut release_transport = None;
        let mut prev: Option<u16> = None;
        while r.remaining() > 0 {
            let typ = r.u16().map_err(|_| EnvelopeError::SubTlvTruncated)?;
            let vlen = r.u16().map_err(|_| EnvelopeError::SubTlvTruncated)?;
            let value = r
                .take(usize::from(vlen))
                .map_err(|_| EnvelopeError::SubTlvTruncated)?;
            // §3.7.4: sorted by type, no duplicates.
            if prev.is_some_and(|p| p >= typ) {
                return Err(EnvelopeError::SubTlvOrder);
            }
            prev = Some(typ);
            match typ {
                SUBTLV_RELEASE_MODE => release_mode = Some(decode_release_mode(value)?),
                SUBTLV_KEY_RECORD_SIG_ALG => sig_alg = Some(decode_sig_alg(value)?),
                SUBTLV_RELEASE_TRANSPORT => release_transport = Some(decode_transport(value)?),
                // SEAM-15 INV-KEY-25: confidential-layer sub-TLVs are refused by baseline readers.
                0x8000..=0x8FFF => return Err(EnvelopeError::Confidential(typ)),
                // SEAM-15 INV-KEY-25: an unknown sub-TLV is refused, never skipped.
                other => return Err(EnvelopeError::UnknownSubTlv(other)),
            }
        }
        let release_mode = release_mode.ok_or(EnvelopeError::MissingReleaseMode)?;
        Ok(Self {
            wrap_alg,
            key_id,
            key_version,
            wrapped,
            release_mode,
            sig_alg,
            release_transport,
        })
    }
}

fn decode_release_mode(value: &[u8]) -> Result<ReleaseMode, EnvelopeError> {
    let [mode, a, b, c] =
        <[u8; 4]>::try_from(value).map_err(|_| EnvelopeError::SubTlvLength(SUBTLV_RELEASE_MODE))?;
    let mode = ReleaseMode::from_code(mode).ok_or(EnvelopeError::ReleaseMode(mode))?;
    if (a, b, c) != (0, 0, 0) {
        return Err(EnvelopeError::ReleaseModeReserved);
    }
    Ok(mode)
}

fn decode_sig_alg(value: &[u8]) -> Result<SigAlg, EnvelopeError> {
    let code = <[u8; 2]>::try_from(value)
        .map_err(|_| EnvelopeError::SubTlvLength(SUBTLV_KEY_RECORD_SIG_ALG))?;
    // SEAM-15 INV-KEY-25: an unknown or reserved signature algorithm is refused.
    SigAlg::from_code(u16::from_be_bytes(code)).map_err(EnvelopeError::SigAlg)
}

fn decode_transport(value: &[u8]) -> Result<ProfileRef, EnvelopeError> {
    ProfileRef::from_cbe_slice(value).map_err(|_| EnvelopeError::ProfileRef)
}

/// Derives `WrapContext v1` (§3.7.2) from a record header's scope, security domain and suite and the record's
/// KEY_CONTEXT and WRAPPED_DEK values: the KEY_CONTEXT supplies purpose and BEP, the WRAPPED_DEK the key ID, version
/// and wrap algorithm.
///
/// # Errors
/// The [`WrapContextError`] of `WrapContext::new` (suite `none`/0x0000, the §3.4 security-domain column).
pub fn derive_wrap_context(
    scope: NamespaceScope,
    security_domain: Option<SecurityDomainId>,
    suite_code: u16,
    suite_version: u16,
    key_context: &KeyContext,
    wrapped: &WrappedDek,
) -> Result<WrapContext, WrapContextError> {
    // SEAM-15 INV-KEY-14: every field of the context comes from the record and its envelope, never from a caller.
    WrapContext::new(WrapContextFields {
        scope,
        bep: key_context.bep,
        security_domain,
        purpose: key_context.purpose,
        key_version: wrapped.key_version,
        key_id: wrapped.key_id,
        suite_code,
        suite_version,
        wrap_alg: wrapped.wrap_alg,
    })
}
