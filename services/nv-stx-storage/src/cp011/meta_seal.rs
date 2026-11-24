//! S6.21 3f(i) B, slice B1: the sealed OBJECT_META carrier's crypto (the XO's "(2) Sealed GO" of 23 November 2026, the
//! SEAM-05 owner's part B and the SEAM-15 owner's condition 1 of the same day). Library only: nothing on a live path
//! calls it yet; slice B2 wires the PUT and the crash replay behind the default-OFF key `object_meta_one_sync_sealed`.
//!
//! The form is `nv-stx-format` `object_meta_sealed` (type `0x000C`, critical, not IN_AAD, value `nonce[12] ‖ ciphertext
//! ‖ tag[16]`). The key is the record's `K_meta`, HKDF-SHA256 of the record's DEK with salt [`META_KEY_SALT`] and info
//! KEY_CONTEXT (40 B) ‖ `record_id` (16 B), derived inside the DEK's one exposure ([`super::record_keys`],
//! `SingleUseDek::expose_once_deriving`) into the DEK's own locked slot ([`SubKey`]).
//!
//! Nonce rule (the SEAM-05 owner's B(2)): a meta nonce is separated from every payload nonce under the DEK BY
//! CONSTRUCTION, because `K_meta` is a different key from the DEK (HKDF key separation: the payload is sealed under the
//! DEK, the meta under `K_meta`, so no nonce is ever used twice under one key). Under `K_meta` each nonce is a fresh
//! random 96-bit value from the OS generator, and each `K_meta` seals one meta (one meta per record, and the record ID
//! is in its derivation).
//!
//! [`open_object_meta`] fails with ONE error class, [`SealedMetaRefused`], for every cause (another key, a value moved
//! to another record or header, a flipped byte, a bad length, a plaintext that does not decode): nothing is decoded
//! or returned before the tag verifies (SEAM-15 OD-KEY-02 C4, INV-KEY-28), and a failed open leaves no plaintext.

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::rand::SecureRandom;
use nv_stx_errors::{NvStxError, err};
use nv_stx_format::object_meta::ObjectMetaV1;
pub(crate) use nv_stx_format::object_meta_sealed::META_KEY_SALT;
use nv_stx_format::object_meta_sealed::{
    MAX_SEALED_META_PLAINTEXT, SEALED_NONCE_LEN, SEALED_OVERHEAD, TLV_OBJECT_META_SEALED,
    object_meta_sealed_aad_into, split_value,
};
use nv_stx_format::record::{REQ_CHAINED, RecordHeaderV1, TLV_CRITICAL, Tlv};
use nv_stx_kms_client::secret::{KeyImportSink, SubKey};
use zeroize::Zeroize;

use super::refuse;

/// The one refusal of [`open_object_meta`]: whatever failed, the caller learns only that the sealed meta does not
/// open under this key for this record, and gets no byte of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SealedMetaRefused;

/// Builds `K_meta`'s AES-256-GCM key from the sub-key bytes it is lent; keeps no copy of them.
#[derive(Default)]
struct MetaKeySink(Option<LessSafeKey>);

impl KeyImportSink for MetaKeySink {
    fn import(&mut self, key: &[u8]) {
        // SEAM-15 OD-KEY-23: the AES-256-GCM key schedule of K_meta lives in aws-lc's heap (cleansed when the
        // LessSafeKey drops, after this one seal or open); K_meta's own bytes stay in the locked slot
        self.0 = UnboundKey::new(&AES_256_GCM, key)
            .ok()
            .map(LessSafeKey::new);
    }
}

fn gcm_key(k_meta: &SubKey) -> Option<LessSafeKey> {
    let mut sink = MetaKeySink::default();
    k_meta.expose_to(&mut sink).ok()?;
    sink.0
}

/// Seals `meta` (encoded as v9, the only form written) into `header`'s `OBJECT_META_SEALED` TLV under `k_meta`, with a
/// fresh random 96-bit nonce from `rng`. `header` is the record's final header: its record AAD (IDs, lengths,
/// representation, IN_AAD TLVs with KEY_CONTEXT) is what the opener recomputes from the header it decodes.
///
/// # Errors
/// `ERR_DEPENDENCY_UNAVAILABLE` when the OS random source fails; `ERR_UNSUPPORTED` for a meta whose sealed form does
/// not fit the header (over [`MAX_SEALED_META_PLAINTEXT`] encoded) or that names a chain (a sealed carrier never closes
/// a chained body: the format's CHAINED rule cannot see inside it), so the caller stays two-sync; `ERR_INTERNAL` for a
/// meta that does not encode, a header that is not an encrypted record's, or a key that cannot be read.
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "S6.21 3f(i) B2 wires it behind object_meta_one_sync_sealed"
    )
)]
pub(crate) fn seal_object_meta(
    rng: &dyn SecureRandom,
    k_meta: &SubKey,
    header: &RecordHeaderV1,
    meta: &ObjectMetaV1,
) -> Result<Tlv, NvStxError> {
    if meta.chain.is_some() {
        return Err(refuse(err::ERR_UNSUPPORTED));
    }
    let mut nonce = [0u8; SEALED_NONCE_LEN];
    rng.fill(&mut nonce)
        .map_err(|_| refuse(err::ERR_DEPENDENCY_UNAVAILABLE))?;
    let plaintext = meta.encode().map_err(|_| refuse(err::ERR_INTERNAL))?;
    seal_value(k_meta, nonce, header, plaintext)
}

/// [`seal_object_meta`] after the nonce is drawn and the meta encoded: the golden vectors' entry point.
fn seal_value(
    k_meta: &SubKey,
    nonce: [u8; SEALED_NONCE_LEN],
    header: &RecordHeaderV1,
    mut plaintext: Vec<u8>,
) -> Result<Tlv, NvStxError> {
    if plaintext.is_empty() || plaintext.len() > MAX_SEALED_META_PLAINTEXT {
        plaintext.zeroize();
        return Err(refuse(err::ERR_UNSUPPORTED));
    }
    if header.required_features & REQ_CHAINED != 0 {
        plaintext.zeroize();
        return Err(refuse(err::ERR_UNSUPPORTED));
    }
    let mut aad = Vec::with_capacity(512);
    if object_meta_sealed_aad_into(header, &mut aad).is_err() {
        plaintext.zeroize();
        return Err(refuse(err::ERR_INTERNAL));
    }
    let Some(key) = gcm_key(k_meta) else {
        plaintext.zeroize();
        return Err(refuse(err::ERR_INTERNAL));
    };
    let tag = match key.seal_in_place_separate_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(aad.as_slice()),
        &mut plaintext,
    ) {
        Ok(t) => t,
        Err(_) => {
            plaintext.zeroize();
            tracing::error!("storage: CP-011: the OBJECT_META seal failed; nothing is written");
            return Err(refuse(err::ERR_INTERNAL));
        }
    };
    let mut value = Vec::with_capacity(plaintext.len() + SEALED_OVERHEAD);
    value.extend_from_slice(&nonce);
    value.extend_from_slice(&plaintext);
    value.extend_from_slice(tag.as_ref());
    Ok(Tlv {
        typ: TLV_OBJECT_META_SEALED,
        // SEAM-04 INV-PF-04: critical, so an older reader refuses it; not IN_AAD, it carries its own tag
        flags: TLV_CRITICAL,
        value,
    })
}

/// Opens `header`'s sealed meta `tlv` under `k_meta` and decodes it.
///
/// # Errors
/// [`SealedMetaRefused`], the one error class, for every failure: a TLV of another type or flags, a header that is
/// chained or not an encrypted record's, a bad length, a tag that does not verify (another key, another record or
/// header, any flipped byte), and a plaintext that does not decode or names a chain. Nothing is decoded before the tag
/// verifies, and no plaintext leaves a failed open.
#[cfg_attr(
    not(test),
    allow(dead_code, reason = "S6.21 3f(i) B2 wires it into the crash replay")
)]
pub(crate) fn open_object_meta(
    k_meta: &SubKey,
    header: &RecordHeaderV1,
    tlv: &Tlv,
) -> Result<ObjectMetaV1, SealedMetaRefused> {
    let mut plaintext = open_value(k_meta, header, tlv)?;
    let meta = ObjectMetaV1::decode(&plaintext);
    plaintext.zeroize();
    match meta {
        Ok(m) if m.chain.is_none() => Ok(m),
        _ => Err(SealedMetaRefused),
    }
}

/// [`open_object_meta`] up to the verified plaintext bytes: the golden vectors' entry point.
fn open_value(
    k_meta: &SubKey,
    header: &RecordHeaderV1,
    tlv: &Tlv,
) -> Result<Vec<u8>, SealedMetaRefused> {
    if tlv.typ != TLV_OBJECT_META_SEALED
        || tlv.flags != TLV_CRITICAL
        || header.required_features & REQ_CHAINED != 0
    {
        return Err(SealedMetaRefused);
    }
    let parts = split_value(&tlv.value).map_err(|_| SealedMetaRefused)?;
    let mut aad = Vec::with_capacity(512);
    object_meta_sealed_aad_into(header, &mut aad).map_err(|_| SealedMetaRefused)?;
    let key = gcm_key(k_meta).ok_or(SealedMetaRefused)?;
    let mut buf = Vec::with_capacity(parts.ciphertext.len() + parts.tag.len());
    buf.extend_from_slice(parts.ciphertext);
    buf.extend_from_slice(&parts.tag);
    // SEAM-15 INV-KEY-28: plaintext only after the tag verified; a failed open wipes whatever the engine wrote
    let opened = key
        .open_in_place(
            Nonce::assume_unique_for_key(parts.nonce),
            Aad::from(aad.as_slice()),
            &mut buf,
        )
        .map(|p| p.len());
    match opened {
        Ok(n) => {
            buf.truncate(n);
            Ok(buf)
        }
        Err(_) => {
            buf.zeroize();
            Err(SealedMetaRefused)
        }
    }
}

#[cfg(test)]
mod tests;
