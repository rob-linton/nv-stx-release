//! The claim seal of an `authorized` `0x8023` console claim (SEAM-23 §3.4.2 "The card keeps device_code,
//! request_nonce and dz ID in its pending claim record ... sealed"; nv-stx3's ruling R-S1 of 7 November 2026).
//!
//! - K = `ServiceKeyStore::derive_secret("mk", "nv-stx/con/claim-seal-key/v1")` (HKDF-SHA256, salt
//!   `nv-stx/keystore-derive/v1`, the MK's PKCS#8 as input keying material): the floor MAC's derivation with its own
//!   label, so K is the MK's and only this card can open its seal.
//! - AES-256-GCM, a fresh 96-bit nonce from the system CSPRNG per seal (never derived, never reused; any rewrite
//!   re-seals).
//! - AAD ([`aad`], 100 bytes) = `"nv-stx/con/claim-seal/v1"` ‖ 0x00 ‖ be16(0x8023) ‖ u8(claim kind) ‖ node_id ‖
//!   claim_id ‖ binding_id ‖ request_id ‖ be64(key_epoch at seal): a seal copied into another claim, card or epoch
//!   does not open.
//! - Plaintext = `nvstx-dcbor-v1` `{1: dz bstr16, 2: request_nonce bstr32, 3: device_code bstr32}`, 89 bytes, built
//!   and parsed here byte for byte (one fixed shape, so no codec), held in [`Zeroizing`] and never logged.
//! - Stored as console-claim key 6 `sealed` = nonce ‖ ciphertext ‖ tag (117 bytes) and key 7 `seal_key_epoch`.
//!
//! A seal that does not open (another MK, another record, another epoch, a flipped byte) is [`SealError::NotOpenable`]:
//! the claim cannot be redeemed, and nothing is re-sent under the same dz.
//!
//! Golden vectors: `tests/data/con-claim-seal-v1.txt`, from the independent `tools/fixture-ref/con_claim_seal_ref.py`.

use std::fmt;

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::rand::SecureRandom;
use nv_stx_console_proto::binding::{
    CLAIM_RECORD_TYPE, ConsoleClaimKind, SEALED_LEN, SealedSecrets,
};
use nv_stx_identity::keystore::{ServiceKeyStore, Zeroizing};
use nv_stx_identity::node::MK_KEY_NAME;
use nv_stx_types::id::{ConsoleBindingId, EnrollmentClaimId, RequestId};

/// The HKDF info label of K.
pub(crate) const SEAL_KEY_INFO: &[u8] = b"nv-stx/con/claim-seal-key/v1";
/// The AAD's domain label (24 bytes).
pub(crate) const SEAL_AAD_LABEL: &[u8; 24] = b"nv-stx/con/claim-seal/v1";
/// The AAD's length.
pub(crate) const SEAL_AAD_LEN: usize = 100;
/// The plaintext's length.
pub(crate) const PLAINTEXT_LEN: usize = 89;
const NONCE_LEN: usize = 12;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the opener's: redeem (slice 2b) opens the seal")
)]
const TAG_LEN: usize = 16;

/// What a seal is bound to (the AAD's fields).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SealContext {
    pub(crate) kind: ConsoleClaimKind,
    pub(crate) node_id: [u8; 16],
    pub(crate) claim_id: EnrollmentClaimId,
    pub(crate) binding_id: ConsoleBindingId,
    pub(crate) request_id: RequestId,
}

/// The sealed secrets of a console's `201`. `Debug` names no byte.
pub(crate) struct ClaimSecrets {
    /// The `DeviceAuthorizationId` raw bytes.
    pub(crate) dz: [u8; 16],
    pub(crate) request_nonce: Zeroizing<[u8; 32]>,
    /// The device polling credential (SEAM-18 S5: no telemetry form).
    pub(crate) device_code: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for ClaimSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-23 INV-CON-05: the device_code is never displayed or logged
        f.write_str("ClaimSecrets(<redacted>)")
    }
}

/// Why a seal was not made or not opened. No variant carries key or secret bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SealError {
    /// The key store, the CSPRNG or the AEAD failed: nothing was sealed.
    Unavailable,
    /// The seal does not open under this card's MK, this record and this epoch, or its plaintext is not the R-S1 shape.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "the opener's: redeem (slice 2b) opens the seal")
    )]
    NotOpenable,
}

/// The AAD of a seal made at `key_epoch`.
pub(crate) fn aad(ctx: &SealContext, key_epoch: u64) -> [u8; SEAL_AAD_LEN] {
    let mut out = [0u8; SEAL_AAD_LEN];
    // SEAM-23 INV-CON-05: the AAD binds the record, so a seal copied into another claim, card or epoch does not open
    let kind = u8::try_from(ctx.kind.code()).unwrap_or(0);
    put(
        &mut out,
        &[
            SEAL_AAD_LABEL,
            &[0],
            &CLAIM_RECORD_TYPE.to_be_bytes(),
            &[kind],
            &ctx.node_id,
            ctx.claim_id.as_bytes(),
            ctx.binding_id.as_bytes(),
            ctx.request_id.as_bytes(),
            &key_epoch.to_be_bytes(),
        ],
    );
    out
}

/// Writes `parts` one after another into `out` (the callers size `out` to their sum exactly).
fn put(out: &mut [u8], parts: &[&[u8]]) {
    let mut at = 0usize;
    for p in parts {
        let end = at.saturating_add(p.len());
        if let Some(dst) = out.get_mut(at..end) {
            dst.copy_from_slice(p);
        }
        at = end;
    }
}

fn plaintext(s: &ClaimSecrets) -> Zeroizing<[u8; PLAINTEXT_LEN]> {
    let mut pt = Zeroizing::new([0u8; PLAINTEXT_LEN]);
    // {1: bstr16, 2: bstr32, 3: bstr32}: map(3), then each key and its shortest bstr head (nvstx-dcbor-v1 E1-E4)
    put(
        &mut pt[..],
        &[
            &[0xa3, 0x01, 0x50],
            &s.dz,
            &[0x02, 0x58, 0x20],
            &s.request_nonce[..],
            &[0x03, 0x58, 0x20],
            &s.device_code[..],
        ],
    );
    pt
}

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the opener's: redeem (slice 2b) opens the seal")
)]
fn parse_plaintext(pt: &[u8]) -> Option<ClaimSecrets> {
    if pt.len() != PLAINTEXT_LEN
        || pt.get(..3)? != [0xa3, 0x01, 0x50]
        || pt.get(19..22)? != [0x02, 0x58, 0x20]
        || pt.get(54..57)? != [0x03, 0x58, 0x20]
    {
        return None;
    }
    let mut dz = [0u8; 16];
    dz.copy_from_slice(pt.get(3..19)?);
    let mut nonce = Zeroizing::new([0u8; 32]);
    nonce.copy_from_slice(pt.get(22..54)?);
    let mut code = Zeroizing::new([0u8; 32]);
    code.copy_from_slice(pt.get(57..89)?);
    Some(ClaimSecrets {
        dz,
        request_nonce: nonce,
        device_code: code,
    })
}

fn gcm_key<S: ServiceKeyStore + ?Sized>(keys: &S) -> Result<LessSafeKey, SealError> {
    let k = keys
        .derive_secret(MK_KEY_NAME, SEAL_KEY_INFO)
        .map_err(|_| SealError::Unavailable)?;
    gcm_key_from(&k)
}

fn gcm_key_from(k: &[u8; 32]) -> Result<LessSafeKey, SealError> {
    UnboundKey::new(&AES_256_GCM, k)
        .map(LessSafeKey::new)
        .map_err(|_| SealError::Unavailable)
}

/// Seals `secrets` for `ctx` at `key_epoch` under K, with a fresh nonce from `rng` (the OS `SystemRandom` in
/// production).
///
/// # Errors
/// [`SealError::Unavailable`]: nothing is sealed.
pub(crate) fn seal<S: ServiceKeyStore + ?Sized>(
    keys: &S,
    ctx: &SealContext,
    key_epoch: u64,
    secrets: &ClaimSecrets,
    rng: &dyn SecureRandom,
) -> Result<SealedSecrets, SealError> {
    let mut nonce = [0u8; NONCE_LEN];
    // SEAM-23 INV-CON-05: a fresh CSPRNG nonce per seal, never derived and never reused
    rng.fill(&mut nonce).map_err(|_| SealError::Unavailable)?;
    let sealed = seal_with(&gcm_key(keys)?, nonce, ctx, key_epoch, secrets)?;
    Ok(SealedSecrets {
        sealed,
        seal_key_epoch: key_epoch,
    })
}

fn seal_with(
    key: &LessSafeKey,
    nonce: [u8; NONCE_LEN],
    ctx: &SealContext,
    key_epoch: u64,
    secrets: &ClaimSecrets,
) -> Result<Vec<u8>, SealError> {
    let pt = plaintext(secrets);
    let mut out = Vec::with_capacity(SEALED_LEN);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&pt[..]);
    let body = out.get_mut(NONCE_LEN..).ok_or(SealError::Unavailable)?;
    let tag = key
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad(ctx, key_epoch)),
            body,
        )
        .map_err(|_| SealError::Unavailable)?;
    out.extend_from_slice(tag.as_ref());
    if out.len() != SEALED_LEN {
        return Err(SealError::Unavailable);
    }
    Ok(out)
}

/// Opens `sealed` for `ctx`, sealed at `sealed.seal_key_epoch`, which must be `current_epoch` (a seal made under
/// another MK epoch is another key's and never opens).
///
/// # Errors
/// [`SealError::NotOpenable`] for any seal that does not open; [`SealError::Unavailable`] if the key store fails.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "redeem (slice 2b) opens the seal")
)]
pub(crate) fn open<S: ServiceKeyStore + ?Sized>(
    keys: &S,
    ctx: &SealContext,
    current_epoch: u64,
    sealed: &SealedSecrets,
) -> Result<ClaimSecrets, SealError> {
    if sealed.seal_key_epoch != current_epoch || sealed.sealed.len() != SEALED_LEN {
        return Err(SealError::NotOpenable);
    }
    open_with(&gcm_key(keys)?, ctx, sealed)
}

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "redeem (slice 2b) opens the seal")
)]
fn open_with(
    key: &LessSafeKey,
    ctx: &SealContext,
    sealed: &SealedSecrets,
) -> Result<ClaimSecrets, SealError> {
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(
        sealed
            .sealed
            .get(..NONCE_LEN)
            .ok_or(SealError::NotOpenable)?,
    );
    let mut body = Zeroizing::new(
        sealed
            .sealed
            .get(NONCE_LEN..)
            .ok_or(SealError::NotOpenable)?
            .to_vec(),
    );
    if body.len() != PLAINTEXT_LEN.saturating_add(TAG_LEN) {
        return Err(SealError::NotOpenable);
    }
    let pt = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad(ctx, sealed.seal_key_epoch)),
            &mut body[..],
        )
        .map_err(|_| SealError::NotOpenable)?;
    parse_plaintext(pt).ok_or(SealError::NotOpenable)
}

#[cfg(test)]
mod tests;
