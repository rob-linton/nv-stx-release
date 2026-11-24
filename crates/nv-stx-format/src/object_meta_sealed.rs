//! S6.21 3f(i) B, slice B1 (cargo feature `object-meta`; the XO's "(2) Sealed GO" of 23 November 2026, the SEAM-05
//! owner's part B and the SEAM-15 owner's conditions of the same day; the SEAM-04 owner's form): the `OBJECT_META_SEALED`
//! TLV, the form an encrypted record carries its object metadata in. A plain `OBJECT_META` is only authenticated by the
//! record AAD (IN_AAD), never encrypted, so on a sealed record it would put the object key, user metadata, tags,
//! principal and ETag on disk as plaintext; a sealed record therefore never carries one (record.rs `check_tlvs`).
//!
//! | Field | |
//! |---|---|
//! | Type | `0x000C` ([`TLV_OBJECT_META_SEALED`]), the first type of §3.9's "reserved baseline" range after `0x000B` |
//! | Flags | critical, NOT IN_AAD: the value carries its own AEAD tag, and a record AAD that included it could not be computed before the meta is sealed |
//! | Value | `nonce[12] ‖ ciphertext ‖ tag[16]`: AES-256-GCM of a v9 `OBJECT_META` value ([`crate::object_meta::ObjectMetaV1`]) under the record's meta key `K_meta`, [`SEALED_OVERHEAD`] = 28 bytes over the plaintext, [`SEALED_OVERHEAD`] + 1 ..= [`MAX_OBJECT_META_SEALED_LEN`] bytes |
//! | AAD | [`object_meta_sealed_aad_into`]: `record_aad_into(header)` ‖ the TLV type (u16 LE) ‖ the record's KEY_CONTEXT value (40 B) |
//! | Where | at most one, on an encrypted `DataChunk` record only (KEY_CONTEXT, AEAD_PARAMS and WRAPPED_DEK all present), never beside a plain `OBJECT_META` or a `CHUNK_LINK` |
//!
//! `K_meta` = HKDF-SHA256(ikm = the record's DEK, salt = [`META_KEY_SALT`], info = KEY_CONTEXT (40 B) ‖ `record_id`
//! (16 B)), derived by the key holder inside the DEK's one exposure (`nv-stx-kms-client` `SingleUseDek::
//! expose_once_deriving`); this crate holds no key and does no crypto. Nonces under `K_meta` are fresh random 96-bit
//! values, one per key: one meta per record, and `K_meta` is a different key from the DEK (HKDF key separation), so a
//! meta nonce never meets a payload nonce under one key by construction.
//!
//! Older binaries: a reader built without `object-meta`, and every reader before this type was assigned, refuses the
//! TLV as an unknown critical TLV (`PF_FORMAT_UNSUPPORTED`, INV-PF-04), never ignores it. A sealed carrier's meta is
//! opaque here, so the q79 C10 `CHAINED` rule (`object_meta::chained_tlvs`) cannot see a chain section inside it: a
//! record that carries `OBJECT_META_SEALED` never sets `REQ_CHAINED`, and its opener refuses a decrypted meta with a
//! chain section.

use crate::error::FormatError;
use crate::record::{
    ENCRYPTION_NONE, FIXED_HEADER_LEN, MAX_TOTAL_HEADER_LEN, RecordHeaderV1, TLV_KEY_CONTEXT,
    record_aad_into,
};

/// The TLV type (S6.21 3f(i) B; §3.9 "reserved baseline", the next free type after the EC escrow's `0x000B`).
pub const TLV_OBJECT_META_SEALED: u16 = 0x000C;
/// The AES-256-GCM nonce at the start of the value.
pub const SEALED_NONCE_LEN: usize = 12;
/// The AES-256-GCM tag at the end of the value.
pub const SEALED_TAG_LEN: usize = 16;
/// The value's bytes beyond its plaintext: the nonce and the tag (28).
pub const SEALED_OVERHEAD: usize = SEALED_NONCE_LEN + SEALED_TAG_LEN;
/// HKDF-SHA256's salt for `K_meta` (SEAM-15 owner condition 1).
pub const META_KEY_SALT: &[u8] = b"nvstx-object-meta-seal-v1";
/// The KEY_CONTEXT value's length (§3.9), the first part of `K_meta`'s info and the last part of the AAD.
pub const KEY_CONTEXT_LEN: usize = 40;
/// The largest WRAPPED_DEK value a sealed record's header is budgeted for: SEAM-15's `nvkm/1` bound on a WRAPPED_DEK
/// value (`nv-stx-kms-proto` `messages::MAX_WRAPPED_DEK_VALUE`, 512 bytes; the v1 writer's is 72).
pub const WRAPPED_DEK_BUDGET: usize = 512;
/// The largest value, fitted to the 8,192-byte header as `MAX_OBJECT_META_LEN` is: the header less the 192-byte fixed
/// header, PROFILE_CONTEXT (8 + 40), KEY_CONTEXT (8 + 40), AEAD_PARAMS (8 + 32), a worst-case WRAPPED_DEK (8 +
/// [`WRAPPED_DEK_BUDGET`]) and this TLV's own 8-byte header, rounded down to 8: 7,336 bytes. A sealed carrier never
/// carries a DEDUP_FINGERPRINT (SEAM-05 owner condition A(5): dedup and sealed exclude each other), and the record
/// encoder refuses any header over 8,192 bytes regardless.
pub const MAX_OBJECT_META_SEALED_LEN: usize = (MAX_TOTAL_HEADER_LEN
    - FIXED_HEADER_LEN
    - (8 + 40)
    - (8 + KEY_CONTEXT_LEN)
    - (8 + 32)
    - (8 + WRAPPED_DEK_BUDGET)
    - 8)
    & !7;
/// The largest v9 `OBJECT_META` value a sealed TLV carries: [`MAX_OBJECT_META_SEALED_LEN`] less the nonce and tag
/// (7,308 bytes; a plain carrier's bound, `MAX_OBJECT_META_LEN`, is 7,936).
pub const MAX_SEALED_META_PLAINTEXT: usize = MAX_OBJECT_META_SEALED_LEN - SEALED_OVERHEAD;

// The sealed bound is the plain bound plus the AEAD overhead at most, and the plaintext bound is never zero.
const _: () = assert!(
    MAX_OBJECT_META_SEALED_LEN <= crate::object_meta::MAX_OBJECT_META_LEN + SEALED_OVERHEAD
);
const _: () = assert!(MAX_OBJECT_META_SEALED_LEN == 7336 && MAX_SEALED_META_PLAINTEXT == 7308);

/// Whether `len` is a valid value length: the nonce, at least one plaintext byte and the tag, up to
/// [`MAX_OBJECT_META_SEALED_LEN`].
#[must_use]
pub fn value_len_ok(len: usize) -> bool {
    (SEALED_OVERHEAD + 1..=MAX_OBJECT_META_SEALED_LEN).contains(&len)
}

/// A value's three parts, borrowed from it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealedMetaParts<'a> {
    pub nonce: [u8; SEALED_NONCE_LEN],
    pub ciphertext: &'a [u8],
    pub tag: [u8; SEALED_TAG_LEN],
}

/// Splits a value into its nonce, ciphertext and tag.
///
/// # Errors
/// `PF_FORMAT_UNSUPPORTED` for a length outside [`value_len_ok`].
pub fn split_value(v: &[u8]) -> Result<SealedMetaParts<'_>, FormatError> {
    if !value_len_ok(v.len()) {
        return Err(FormatError::Unsupported("OBJECT_META_SEALED length"));
    }
    let (nonce, rest) = v
        .split_first_chunk::<SEALED_NONCE_LEN>()
        .ok_or(FormatError::Unsupported("OBJECT_META_SEALED length"))?;
    let (ciphertext, tag) = rest
        .split_last_chunk::<SEALED_TAG_LEN>()
        .ok_or(FormatError::Unsupported("OBJECT_META_SEALED length"))?;
    Ok(SealedMetaParts {
        nonce: *nonce,
        ciphertext,
        tag: *tag,
    })
}

/// The record's one KEY_CONTEXT value.
///
/// # Errors
/// `PF_FORMAT_UNSUPPORTED` for an unencrypted record, or one without exactly one 40-byte KEY_CONTEXT.
pub fn key_context(h: &RecordHeaderV1) -> Result<&[u8; KEY_CONTEXT_LEN], FormatError> {
    if h.encryption_code == ENCRYPTION_NONE {
        return Err(FormatError::Unsupported(
            "OBJECT_META_SEALED on an unencrypted record",
        ));
    }
    let mut it = h.tlvs.iter().filter(|t| t.typ == TLV_KEY_CONTEXT);
    match (it.next(), it.next()) {
        (Some(t), None) => t
            .value
            .as_slice()
            .try_into()
            .map_err(|_| FormatError::Unsupported("KEY_CONTEXT length is not 40")),
        _ => Err(FormatError::Unsupported(
            "OBJECT_META_SEALED needs exactly one KEY_CONTEXT",
        )),
    }
}

/// The AAD of `h`'s `OBJECT_META_SEALED` value, into `out` (cleared and refilled): `record_aad_into(h)` ‖
/// [`TLV_OBJECT_META_SEALED`] (u16 LE) ‖ the record's KEY_CONTEXT value. The record AAD already binds the tenant,
/// namespace, security domain and record IDs, the lengths, the representation and every IN_AAD TLV (KEY_CONTEXT
/// included), so a value moved to another record, or to a record whose header differs in any of those, does not open.
/// The TLV itself is not IN_AAD, so adding it leaves the payload's AAD unchanged. Pure: no key or payload byte is read.
///
/// # Errors
/// As [`key_context`] and `record_aad_into`.
pub fn object_meta_sealed_aad_into(
    h: &RecordHeaderV1,
    out: &mut Vec<u8>,
) -> Result<(), FormatError> {
    // SEAM-04 INV-PF-19: the meta's AAD is the record's (identity and lengths in, physical fields out), then its type
    // and envelope context
    let kc = key_context(h)?;
    record_aad_into(h, out)?;
    out.extend_from_slice(&TLV_OBJECT_META_SEALED.to_le_bytes());
    out.extend_from_slice(kc);
    Ok(())
}
